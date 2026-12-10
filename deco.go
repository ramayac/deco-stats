package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5" // #nosec G501 -- TP-Link Deco BE-series LuCI protocol requires MD5("admin"+password)
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxResponseBytes = 4 << 20 // 4 MiB
	sessionMaxAge    = 4 * time.Minute
	requestGap       = 150 * time.Millisecond
)

// Stats is the simplified JSON payload exposed on GET /stats for Homepage.
type Stats struct {
	ClientsOnline   int    `json:"clients_online"`
	ClientsTotal    int    `json:"clients_total"`
	ClientsWired    int    `json:"clients_wired"`
	ClientsWireless int    `json:"clients_wireless"`
	DownloadKbps    int    `json:"download_kbps"`
	UploadKbps      int    `json:"upload_kbps"`
	CPUPercent      int    `json:"cpu_percent"`
	MemPercent      int    `json:"mem_percent"`
	NodesOnline     int    `json:"nodes_online"`
	NodesTotal      int    `json:"nodes_total"`
	WANIP           string `json:"wan_ip,omitempty"`
	UpdatedAt       string `json:"updated_at"`
}

// flexInt unmarshals JSON numbers or numeric strings (some Deco firmwares quote speeds).
type flexInt int

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" || s == `""` {
		*f = 0
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = strings.TrimSpace(s[1 : len(s)-1])
		if s == "" {
			*f = 0
			return nil
		}
	}
	if n, err := strconv.Atoi(s); err == nil {
		*f = flexInt(n)
		return nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return err
	}
	*f = flexInt(math.Round(v))
	return nil
}

// DecoClient talks to the local LuCI HTTP API on TP-Link Deco BE-series routers.
type DecoClient struct {
	baseURL  string
	password string
	http     *http.Client

	mu       sync.Mutex
	aesKey   []byte
	aesIV    []byte
	pwdN     *big.Int
	pwdE     int
	signN    *big.Int
	signE    int
	seq      int
	stok     string
	authTime time.Time
}

// NewDecoClient creates a client for host (e.g. "192.168.1.124" or "http://192.168.1.124").
func NewDecoClient(host, password string) (*DecoClient, error) {
	base := strings.TrimRight(strings.TrimSpace(host), "/")
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "http://" + base
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &DecoClient{
		baseURL:  base,
		password: password,
		http: &http.Client{
			Jar:     jar,
			Timeout: 15 * time.Second,
		},
	}, nil
}

// generateDigitKeyIV generates 16-byte ASCII digit strings matching tpEncrypt.js.
func generateDigitKeyIV() ([]byte, []byte, error) {
	gen := func() ([]byte, error) {
		buf := make([]byte, 16)
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		for i := range buf {
			buf[i] = '0' + (buf[i] % 10)
		}
		return buf, nil
	}
	k, err := gen()
	if err != nil {
		return nil, nil, err
	}
	iv, err := gen()
	if err != nil {
		return nil, nil, err
	}
	return k, iv, nil
}

func pkcs7Pad(data []byte) []byte {
	pad := aes.BlockSize - len(data)%aes.BlockSize
	return append(data, bytes.Repeat([]byte{byte(pad & 0xff)}, pad)...)
}

func pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("empty decrypted data")
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > aes.BlockSize || pad > len(data) {
		return nil, fmt.Errorf("invalid PKCS7 padding %d", pad)
	}
	for i := len(data) - pad; i < len(data); i++ {
		if data[i] != byte(pad) {
			return nil, fmt.Errorf("inconsistent PKCS7 padding")
		}
	}
	return data[:len(data)-pad], nil
}

func aesEncryptBase64(plain, key, iv []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	padded := pkcs7Pad(plain)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return base64.StdEncoding.EncodeToString(out), nil
}

func aesDecryptBase64(b64 string, key, iv []byte) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("invalid ciphertext length %d", len(raw))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(raw))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, raw)
	return pkcs7Unpad(out)
}

// rsaEncryptPKCS1v15 supports 512-bit and 1024-bit RSA moduli (crypto/rsa rejects <1024-bit).
func rsaEncryptPKCS1v15(data []byte, n *big.Int, e int) ([]byte, error) {
	modSize := (n.BitLen() + 7) / 8
	if len(data) > modSize-11 {
		return nil, fmt.Errorf("chunk len %d exceeds max %d", len(data), modSize-11)
	}
	padded := make([]byte, modSize)
	padded[0] = 0x00
	padded[1] = 0x02
	psLen := modSize - len(data) - 3
	randBuf := make([]byte, psLen*2)
	if _, err := rand.Read(randBuf); err != nil {
		return nil, err
	}
	for i, j := 0, 0; i < psLen; j++ {
		if j >= len(randBuf) {
			if _, err := rand.Read(randBuf); err != nil {
				return nil, err
			}
			j = 0
		}
		if randBuf[j] != 0 {
			padded[2+i] = randBuf[j]
			i++
		}
	}
	padded[2+psLen] = 0x00
	copy(padded[3+psLen:], data)

	m := new(big.Int).SetBytes(padded)
	c := new(big.Int).Exp(m, big.NewInt(int64(e)), n)
	res := c.Bytes()
	if len(res) < modSize {
		full := make([]byte, modSize)
		copy(full[modSize-len(res):], res)
		res = full
	}
	return res, nil
}

func rsaEncryptChunkedHex(text string, n *big.Int, e int) (string, error) {
	modSize := (n.BitLen() + 7) / 8
	step := modSize - 11
	if step <= 0 {
		return "", fmt.Errorf("RSA modulus too small: %d bits", n.BitLen())
	}
	var sb strings.Builder
	for i := 0; i < len(text); i += step {
		end := min(i+step, len(text))
		enc, err := rsaEncryptPKCS1v15([]byte(text[i:end]), n, e)
		if err != nil {
			return "", err
		}
		sb.WriteString(hex.EncodeToString(enc))
	}
	return sb.String(), nil
}

func (c *DecoClient) postPlainJSON(ctx context.Context, path string, payload any) ([]byte, int, error) {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Referer", c.baseURL+"/webpages/index.html")

	resp, err := c.http.Do(req) // #nosec G704 -- baseURL is operator-configured via DECO_HOST
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	return b, resp.StatusCode, err
}

func (c *DecoClient) fetchKeys(ctx context.Context) error {
	b, status, err := c.postPlainJSON(ctx, "/cgi-bin/luci/;stok=/login?form=keys", map[string]string{"operation": "read"})
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("form=keys HTTP %d", status)
	}
	var out struct {
		Result struct {
			Password []string `json:"password"`
		} `json:"result"`
		ErrorCode int `json:"error_code"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return fmt.Errorf("form=keys parse: %w", err)
	}
	if out.ErrorCode != 0 || len(out.Result.Password) < 2 {
		return fmt.Errorf("form=keys error_code=%d", out.ErrorCode)
	}
	n, ok := new(big.Int).SetString(out.Result.Password[0], 16)
	if !ok {
		return fmt.Errorf("invalid password RSA modulus")
	}
	eBig, ok := new(big.Int).SetString(out.Result.Password[1], 16)
	if !ok {
		return fmt.Errorf("invalid password RSA exponent")
	}
	c.pwdN = n
	c.pwdE = int(eBig.Int64())
	return nil
}

func (c *DecoClient) fetchAuth(ctx context.Context) error {
	b, status, err := c.postPlainJSON(ctx, "/cgi-bin/luci/;stok=/login?form=auth", map[string]string{"operation": "read"})
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("form=auth HTTP %d", status)
	}
	var out struct {
		Result struct {
			Key []string `json:"key"`
			Seq int      `json:"seq"`
		} `json:"result"`
		ErrorCode int `json:"error_code"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return fmt.Errorf("form=auth parse: %w", err)
	}
	if out.ErrorCode != 0 || len(out.Result.Key) < 2 {
		return fmt.Errorf("form=auth error_code=%d", out.ErrorCode)
	}
	n, ok := new(big.Int).SetString(out.Result.Key[0], 16)
	if !ok {
		return fmt.Errorf("invalid auth RSA modulus")
	}
	eBig, ok := new(big.Int).SetString(out.Result.Key[1], 16)
	if !ok {
		return fmt.Errorf("invalid auth RSA exponent")
	}
	c.signN = n
	c.signE = int(eBig.Int64())
	c.seq = out.Result.Seq
	return nil
}

func (c *DecoClient) signature(dataLen int, isLogin bool) (string, error) {
	sum := md5.Sum([]byte("admin" + c.password)) // #nosec G401 -- required by TP-Link Deco LuCI signature protocol
	h := hex.EncodeToString(sum[:])
	var plain string
	if isLogin {
		plain = fmt.Sprintf("k=%s&i=%s&h=%s&s=%d", string(c.aesKey), string(c.aesIV), h, c.seq+dataLen)
	} else {
		plain = fmt.Sprintf("h=%s&s=%d", h, c.seq+dataLen)
	}
	return rsaEncryptChunkedHex(plain, c.signN, c.signE)
}

func (c *DecoClient) postEncrypted(ctx context.Context, path string, payload any, isLogin bool) ([]byte, int, error) {
	plainBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, err
	}
	encData, err := aesEncryptBase64(plainBytes, c.aesKey, c.aesIV)
	if err != nil {
		return nil, 0, err
	}
	sig, err := c.signature(len(encData), isLogin)
	if err != nil {
		return nil, 0, err
	}

	formBody := fmt.Sprintf("sign=%s&data=%s", sig, url.QueryEscape(encData))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, strings.NewReader(formBody))
	if err != nil {
		return nil, 0, err
	}
	// Deco BE-series LuCI requires Content-Type: application/json even with sign=...&data=... body.
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Referer", c.baseURL+"/webpages/index.html")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")

	resp, err := c.http.Do(req) // #nosec G704 -- baseURL is operator-configured via DECO_HOST
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	var env struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(rawResp, &env); err != nil {
		return rawResp, resp.StatusCode, fmt.Errorf("non-JSON response (HTTP %d)", resp.StatusCode)
	}
	if env.Data == "" {
		return rawResp, resp.StatusCode, fmt.Errorf("empty encrypted data (HTTP %d)", resp.StatusCode)
	}
	dec, err := aesDecryptBase64(env.Data, c.aesKey, c.aesIV)
	if err != nil {
		return rawResp, resp.StatusCode, fmt.Errorf("AES decrypt failed (HTTP %d): %w", resp.StatusCode, err)
	}
	return dec, resp.StatusCode, nil
}

func (c *DecoClient) loginLocked(ctx context.Context) error {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	c.http.Jar = jar
	key, iv, err := generateDigitKeyIV()
	if err != nil {
		return err
	}
	c.aesKey = key
	c.aesIV = iv

	if err := c.fetchKeys(ctx); err != nil {
		return err
	}
	if err := c.fetchAuth(ctx); err != nil {
		return err
	}
	encPwd, err := rsaEncryptChunkedHex(c.password, c.pwdN, c.pwdE)
	if err != nil {
		return fmt.Errorf("encrypt password: %w", err)
	}
	payload := map[string]any{
		"operation": "login",
		"params": map[string]string{
			"password": encPwd,
		},
	}
	dec, status, err := c.postEncrypted(ctx, "/cgi-bin/luci/;stok=/login?form=login", payload, true)
	if err != nil {
		return fmt.Errorf("login failed (HTTP %d): %w", status, err)
	}
	var resp struct {
		Result struct {
			Stok string `json:"stok"`
		} `json:"result"`
		ErrorCode int `json:"error_code"`
	}
	if err := json.Unmarshal(dec, &resp); err != nil {
		return fmt.Errorf("login decode failed (HTTP %d): %w", status, err)
	}
	if resp.ErrorCode != 0 || resp.Result.Stok == "" {
		return fmt.Errorf("login rejected (HTTP %d, error_code=%d)", status, resp.ErrorCode)
	}
	c.stok = resp.Result.Stok
	c.authTime = time.Now()
	return nil
}

func (c *DecoClient) callLocked(ctx context.Context, endpoint string, payload any) ([]byte, error) {
	path := fmt.Sprintf("/cgi-bin/luci/;stok=%s%s", c.stok, endpoint)
	dec, status, err := c.postEncrypted(ctx, path, payload, false)
	if err != nil {
		return nil, fmt.Errorf("%s (HTTP %d): %w", endpoint, status, err)
	}
	return dec, nil
}

// FetchStats retrieves CPU, RAM, connected clients, and mesh node counts.
func (c *DecoClient) FetchStats(ctx context.Context) (Stats, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	freshLogin := false
	if c.stok == "" || time.Since(c.authTime) >= sessionMaxAge {
		if err := c.loginLocked(ctx); err != nil {
			return Stats{}, err
		}
		freshLogin = true
	}

	stats, err := c.fetchStatsLocked(ctx)
	if err != nil && !freshLogin && ctx.Err() == nil {
		// Session may have expired early; try one clean re-login.
		c.stok = ""
		if loginErr := c.loginLocked(ctx); loginErr != nil {
			return Stats{}, fmt.Errorf("re-auth after %v: %w", err, loginErr)
		}
		stats, err = c.fetchStatsLocked(ctx)
	}
	if err != nil {
		return Stats{}, err
	}
	return stats, nil
}

func (c *DecoClient) fetchStatsLocked(ctx context.Context) (Stats, error) {
	sleep := func() error {
		select {
		case <-time.After(requestGap):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	perfRaw, err := c.callLocked(ctx, "/admin/network?form=performance", map[string]string{"operation": "read"})
	if err != nil {
		return Stats{}, err
	}
	if err := sleep(); err != nil {
		return Stats{}, err
	}

	clientsRaw, err := c.callLocked(ctx, "/admin/client?form=client_list", map[string]any{
		"operation": "read",
		"params":    map[string]string{"device_mac": "default"},
	})
	if err != nil {
		return Stats{}, err
	}
	if err := sleep(); err != nil {
		return Stats{}, err
	}

	devicesRaw, err := c.callLocked(ctx, "/admin/device?form=device_list", map[string]string{"operation": "read"})
	if err != nil {
		return Stats{}, err
	}

	// Best-effort WAN IP query (may be absent or unsupported in Access Point mode).
	var wanRaw []byte
	if err := sleep(); err == nil {
		if raw, wanErr := c.callLocked(ctx, "/admin/network?form=wan_ipv4", map[string]string{"operation": "read"}); wanErr == nil {
			wanRaw = raw
		}
	}

	return parseStats(perfRaw, clientsRaw, devicesRaw, wanRaw, time.Now().UTC())
}

// Logout releases the active LuCI session on the router. Best-effort; safe to call when logged out.
func (c *DecoClient) Logout(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stok == "" {
		return
	}
	_, _ = c.callLocked(ctx, "/admin/system?form=logout", map[string]string{"operation": "write"})
	c.stok = ""
	c.authTime = time.Time{}
}

func parseWANIP(wanRaw []byte) string {
	if len(wanRaw) == 0 {
		return ""
	}
	var wan struct {
		Result struct {
			WAN struct {
				IPInfo struct {
					IP string `json:"ip"`
				} `json:"ip_info"`
			} `json:"wan"`
		} `json:"result"`
		ErrorCode int `json:"error_code"`
	}
	if err := json.Unmarshal(wanRaw, &wan); err != nil || wan.ErrorCode != 0 {
		return ""
	}
	return strings.TrimSpace(wan.Result.WAN.IPInfo.IP)
}

func parseStats(perfRaw, clientsRaw, devicesRaw, wanRaw []byte, now time.Time) (Stats, error) {
	var perf struct {
		Result struct {
			CPUUsage float64 `json:"cpu_usage"`
			MemUsage float64 `json:"mem_usage"`
		} `json:"result"`
		ErrorCode int `json:"error_code"`
	}
	if err := json.Unmarshal(perfRaw, &perf); err != nil {
		return Stats{}, fmt.Errorf("parse performance: %w", err)
	}
	if perf.ErrorCode != 0 {
		return Stats{}, fmt.Errorf("performance error_code=%d", perf.ErrorCode)
	}

	var clients struct {
		Result struct {
			ClientList []struct {
				Online    bool    `json:"online"`
				WireType  string  `json:"wire_type"`
				DownSpeed flexInt `json:"down_speed"`
				UpSpeed   flexInt `json:"up_speed"`
			} `json:"client_list"`
		} `json:"result"`
		ErrorCode int `json:"error_code"`
	}
	if err := json.Unmarshal(clientsRaw, &clients); err != nil {
		return Stats{}, fmt.Errorf("parse clients: %w", err)
	}
	if clients.ErrorCode != 0 {
		return Stats{}, fmt.Errorf("clients error_code=%d", clients.ErrorCode)
	}

	var devices struct {
		Result struct {
			DeviceList []struct {
				InetStatus  string `json:"inet_status"`
				GroupStatus string `json:"group_status"`
			} `json:"device_list"`
		} `json:"result"`
		ErrorCode int `json:"error_code"`
	}
	if err := json.Unmarshal(devicesRaw, &devices); err != nil {
		return Stats{}, fmt.Errorf("parse devices: %w", err)
	}
	if devices.ErrorCode != 0 {
		return Stats{}, fmt.Errorf("devices error_code=%d", devices.ErrorCode)
	}

	s := Stats{
		ClientsTotal: len(clients.Result.ClientList),
		CPUPercent:   int(math.Round(perf.Result.CPUUsage * 100)),
		MemPercent:   int(math.Round(perf.Result.MemUsage * 100)),
		NodesTotal:   len(devices.Result.DeviceList),
		WANIP:        parseWANIP(wanRaw),
		UpdatedAt:    now.Format(time.RFC3339),
	}
	for _, cl := range clients.Result.ClientList {
		if cl.Online {
			s.ClientsOnline++
			s.DownloadKbps += int(cl.DownSpeed)
			s.UploadKbps += int(cl.UpSpeed)
			if cl.WireType == "wired" {
				s.ClientsWired++
			} else {
				s.ClientsWireless++
			}
		}
	}
	for _, d := range devices.Result.DeviceList {
		if d.InetStatus == "online" || d.GroupStatus == "connected" {
			s.NodesOnline++
		}
	}
	return s, nil
}
