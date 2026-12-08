package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/certimate-go/certimate/pkg/plugin"
)

type accessConfig struct {
	ServerURL                string `json:"serverUrl"`
	Username                 string `json:"username"`
	Password                 string `json:"password"`
	AllowInsecureConnections bool   `json:"allowInsecureConnections"`
}
type deployConfig struct{}

type controller struct {
	client    *http.Client
	baseURL   *url.URL
	cookies   []*http.Cookie
	csrfToken string
}

var versionPattern = regexp.MustCompile(`version-num="([0-9]+)\.([0-9]+)\.[^"]+"`)

func deploy(ctx context.Context, client *http.Client, endpoint *url.URL, credentials accessConfig, _ deployConfig, cert tls.Certificate, payload plugin.DeployPayload, _ *slog.Logger) error {
	if credentials.Username == "" || credentials.Password == "" {
		return errors.New("RUCKUS username and password are required")
	}
	panel := controller{client: client}
	if err := panel.login(ctx, endpoint, credentials); err != nil {
		return err
	}
	switch cert.PrivateKey.(type) {
	case *rsa.PrivateKey:
	case *ecdsa.PrivateKey:
		supports, err := panel.supportsECC(ctx)
		if err != nil {
			return err
		}
		if !supports {
			return errors.New("ECDSA certificates require RUCKUS Unleashed 200.13 or later")
		}
	default:
		return errors.New("RUCKUS certificate deployment requires an RSA or ECDSA key")
	}
	if err := panel.upload(ctx, "uploadcert", payload.CertificatePEM); err != nil {
		return fmt.Errorf("upload RUCKUS certificate: %w", err)
	}
	if err := panel.upload(ctx, "uploadprivatekey", payload.PrivateKeyPEM); err != nil {
		return fmt.Errorf("upload RUCKUS private key: %w", err)
	}

	var host bytes.Buffer
	if err := xml.EscapeText(&host, []byte(endpoint.Hostname())); err != nil {
		return errors.New("could not encode RUCKUS hostname")
	}
	replace := `<ajax-request action="docmd" comp="system" updater="rid.0.5" xcmd="replace-cert" checkAbility="6" timeout="-1"><xcmd cmd="replace-cert" cn="` + host.String() + `"/></ajax-request>`
	if _, err := panel.command(ctx, replace); err != nil {
		return fmt.Errorf("replace RUCKUS certificate: %w", err)
	}
	const reboot = `<ajax-request action="docmd" comp="worker" updater="rid.0.5" xcmd="cert-reboot" checkAbility="6"><xcmd cmd="cert-reboot" action="undefined"/></ajax-request>`
	if _, err := panel.command(ctx, reboot); err != nil {
		return fmt.Errorf("RUCKUS certificate replaced but reboot was not confirmed: %w", err)
	}
	return nil
}

func (p *controller) login(ctx context.Context, origin *url.URL, credentials accessConfig) error {
	resp, err := p.request(ctx, http.MethodGet, origin, "", nil)
	if err != nil {
		return fmt.Errorf("discover RUCKUS login: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return errors.New("RUCKUS did not redirect to a login page")
	}
	login, err := resp.Location()
	if err != nil || login.Scheme != origin.Scheme || !strings.EqualFold(login.Host, origin.Host) || login.User != nil {
		return errors.New("RUCKUS redirected to a different controller; configure its preferred master or management address")
	}
	switch path.Base(login.Path) {
	case "index.html":
		return errors.New("RUCKUS Unleashed management is rebuilding")
	case "wizard.jsp":
		return errors.New("RUCKUS controller setup is incomplete")
	}

	p.cookies = resp.Cookies()
	form := url.Values{"username": {credentials.Username}, "password": {credentials.Password}, "ok": {"Log In"}}
	resp, err = p.request(ctx, http.MethodPost, login, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("log in to RUCKUS: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return fmt.Errorf("RUCKUS login did not create a session (HTTP %d)", resp.StatusCode)
	}
	p.cookies = resp.Cookies()
	if len(p.cookies) == 0 {
		return errors.New("RUCKUS login response is missing the session cookie")
	}
	p.csrfToken = resp.Header.Get("HTTP_X_CSRF_TOKEN")
	if p.csrfToken == "" {
		p.csrfToken = resp.Header.Get("X-CSRF-Token")
	}
	p.baseURL = &url.URL{Scheme: login.Scheme, Host: login.Host, Path: path.Dir(login.Path)}
	return nil
}

func (p *controller) supportsECC(ctx context.Context) (bool, error) {
	const versionQuery = `<ajax-request action="getstat" comp="system"><sysinfo/></ajax-request>`
	body, err := p.command(ctx, versionQuery)
	if err != nil {
		return false, fmt.Errorf("read RUCKUS firmware version: %w", err)
	}
	matches := versionPattern.FindSubmatch(body)
	if len(matches) != 3 {
		return false, nil
	}
	major, _ := strconv.Atoi(string(matches[1]))
	minor, _ := strconv.Atoi(string(matches[2]))
	return major > 200 || major == 200 && minor >= 13, nil
}

func (p *controller) upload(ctx context.Context, operation, payload string) error {
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	header := make(textproto.MIMEHeader)
	header.Set("Content-Disposition", `form-data; name="u"; filename="`+operation+`"`)
	header.Set("Content-Type", "application/octet-stream")
	part, err := form.CreatePart(header)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(part, payload); err != nil {
		return err
	}
	if err := form.WriteField("action", operation); err != nil {
		return err
	}
	if err := form.WriteField("callback", "uploader_"+operation); err != nil {
		return err
	}
	if err := form.Close(); err != nil {
		return err
	}
	address := p.baseURL.JoinPath("_upload.jsp")
	address.RawQuery = "request_type=xhr"
	_, err = p.post(ctx, address, form.FormDataContentType(), &body)
	return err
}

func (p *controller) command(ctx context.Context, xml string) ([]byte, error) {
	return p.post(ctx, p.baseURL.JoinPath("_cmdstat.jsp"), "text/xml", strings.NewReader(xml))
}

func (p *controller) post(ctx context.Context, address *url.URL, contentType string, body io.Reader) ([]byte, error) {
	resp, err := p.request(ctx, http.MethodPost, address, contentType, body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("controller rejected the request (HTTP %d)", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	// These endpoints may also return an HTML login form or an XML error in a 200 response.
	lower := bytes.ToLower(data)
	if bytes.Contains(lower, []byte(`name="password"`)) || bytes.Contains(lower, []byte("<error>")) || bytes.Contains(lower, []byte(`status="error"`)) || bytes.Contains(lower, []byte(`success="false"`)) {
		return nil, errors.New("controller did not accept the request")
	}
	return data, nil
}

func (p *controller) request(ctx context.Context, method string, address *url.URL, contentType string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, address.String(), body)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for _, cookie := range p.cookies {
		req.AddCookie(cookie)
	}
	if p.csrfToken != "" {
		req.Header.Set("X-CSRF-Token", p.csrfToken)
	}
	return p.client.Do(req)
}
