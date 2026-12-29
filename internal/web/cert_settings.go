package web

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/max-zit/passzit/internal/store"
)

// StartCerts uses the saved certificate settings and renews Let's Encrypt
// certificates in the background (checked twice a day).
func (s *Server) StartCerts(ctx context.Context) {
	if s.Certs == nil {
		return
	}
	if _, port, err := net.SplitHostPort(s.RunningMgmt); err == nil {
		s.Certs.mu.Lock()
		s.Certs.port = port
		s.Certs.mu.Unlock()
	}
	use := func() bool {
		c, err := s.certSettings(ctx)
		if err != nil {
			s.log.Error("console certificate", "err", err)
			return false
		}
		if err := s.Certs.apply(c); err != nil {
			s.log.Error("console certificate", "err", err)
			s.Certs.setErr(err.Error())
		}
		return true
	}
	used := use()
	go func() {
		for !used { // the database did not answer: the trusted certificate is still to come
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
			used = use()
		}
		for {
			s.warnCertExpiry(ctx)
			if err := s.renewCert(ctx); err != nil {
				s.log.Error("renew the Let's Encrypt certificate", "err", err)
				s.notifyAdmins(ctx, mailText{Subject: "The certificate was not renewed",
					Lines: [][]any{{"PassZit could not renew the Let's Encrypt certificate of the console: %s", err.Error()}, {"The current certificate stays in use until it expires."}}}, "/settings/certificate")
				_ = s.store.Audit(ctx, "-", "local", "settings.certificate", "server", "Let's Encrypt renewal failed: "+err.Error())
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(12 * time.Hour):
			}
		}
	}()
}

// certSettings reads the settings. After an error nothing may be applied:
// "self" only means that somebody chose it, or nobody anything.
func (s *Server) certSettings(ctx context.Context) (CertSettings, error) {
	c := CertSettings{Mode: "self", Challenge: "http", RedirectHTTP: true}
	if err := s.store.GetSetting(ctx, settingCert, &c); err != nil {
		return CertSettings{}, fmt.Errorf("the certificate settings cannot be read: %w", err)
	}
	return c, nil
}

// certBack uses the saved settings again after a try with others; was are the
// ones from before it, when the saved ones cannot be read.
func (s *Server) certBack(ctx context.Context, was CertSettings) {
	s.certSave.Lock()
	defer s.certSave.Unlock()
	c, err := s.certSettings(ctx)
	if err != nil {
		s.log.Error("console certificate", "err", err)
		c = was
	}
	_ = s.Certs.apply(c)
}

func (s *Server) cloudflareToken(c CertSettings) string {
	if c.CloudflareToken == "" {
		return ""
	}
	t, err := s.store.OpenSecret(cfPurpose, c.CloudflareToken)
	if err != nil {
		return ""
	}
	return t
}

// renewCert renews a Let's Encrypt certificate that expires soon.
func (s *Server) renewCert(ctx context.Context) error {
	cfg, err := s.certSettings(ctx)
	if err != nil {
		return err
	}
	if cfg.Mode != "acme" {
		return nil
	}
	if cur := s.Certs.loadCert(); cur != nil && cur.Leaf != nil && time.Until(cur.Leaf.NotAfter) > renewBefore {
		return nil
	}
	certPEM, keyPEM, err := s.Certs.obtainACME(ctx, cfg, s.cloudflareToken(cfg), nil)
	if err != nil {
		s.Certs.setErr(err.Error())
		return err
	}
	_, err = s.useRenewed(ctx, cfg, certPEM, keyPEM)
	return err
}

// useRenewed installs a certificate Let's Encrypt gave for cfg, unless the
// settings were changed while it was made (minutes): an uploaded certificate
// must not be overwritten.
func (s *Server) useRenewed(ctx context.Context, cfg CertSettings, certPEM, keyPEM []byte) (used bool, err error) {
	s.certSave.Lock()
	defer s.certSave.Unlock()
	now, err := s.certSettings(ctx)
	if err != nil {
		return false, err
	}
	if now != cfg {
		s.log.Info("the certificate settings changed during the renewal; the renewed certificate is not used")
		return false, nil
	}
	if err := s.Certs.saveCert(certPEM, keyPEM); err != nil {
		s.Certs.setErr(err.Error())
		return false, err
	}
	s.Certs.setErr("")
	return true, s.Certs.apply(cfg)
}

type certData struct {
	C        CertSettings
	HasToken bool
	Staging  bool
	Trusted  *CertInfo
	Self     *CertInfo
	LastErr  string
	Port     string
}

func (s *Server) handleCertificate(w http.ResponseWriter, r *http.Request) {
	c, err := s.certSettings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.showCertificate(w, r, http.StatusOK, c, "")
}

func (s *Server) showCertificate(w http.ResponseWriter, r *http.Request, status int, c CertSettings, errMsg string) {
	d := &certData{C: c, HasToken: c.CloudflareToken != "", Staging: c.ACMEDirectory == letsEncryptStaging}
	d.C.CloudflareToken = ""
	if s.Certs != nil {
		d.Trusted, d.Self, d.LastErr = s.Certs.status()
		d.Port = s.Certs.port
	}
	p := &Page{Title: "Certificate", Nav: "settings", Data: d}
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "certificate", p)
}

// readPEM reads an uploaded file or a pasted text field.
func readPEM(r *http.Request, name string) []byte {
	if f, _, err := r.FormFile(name + "_file"); err == nil {
		defer f.Close()
		if b, err := io.ReadAll(io.LimitReader(f, 1<<20)); err == nil && len(b) > 0 {
			return b
		}
	}
	return []byte(strings.TrimSpace(r.PostFormValue(name)))
}

func (s *Server) handleCertificateSave(w http.ResponseWriter, r *http.Request) {
	const back = "/settings/certificate"
	if s.Certs == nil {
		s.redirectErr(w, r, back, "The certificate cannot be changed in this mode.")
		return
	}
	if err := r.ParseMultipartForm(4 << 20); err != nil && err != http.ErrNotMultipart {
		s.redirectErr(w, r, back, "The upload is too large.")
		return
	}
	// a held request keeps only the form's fields: uploaded files go there
	for _, name := range []string{"cert_pem", "key_pem"} {
		if b := readPEM(r, name); len(b) > 0 && r.PostForm != nil {
			r.PostForm.Set(name, string(b))
			r.Form.Set(name, string(b))
		}
	}
	old, err := s.certSettings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	c := CertSettings{
		Mode:         r.PostFormValue("mode"),
		Hostname:     strings.ToLower(strings.TrimSpace(r.PostFormValue("hostname"))),
		RedirectHTTP: r.PostFormValue("redirect_http") == "on",
		ACMEEmail:    strings.TrimSpace(r.PostFormValue("acme_email")),
		Challenge:    r.PostFormValue("challenge"),
	}
	token := strings.TrimSpace(r.PostFormValue("cloudflare_token"))
	if token != "" {
		c.CloudflareToken = s.store.SealSecret(cfPurpose, token)
	} else {
		c.CloudflareToken, token = old.CloudflareToken, s.cloudflareToken(old)
	}
	if r.PostFormValue("staging") == "on" {
		c.ACMEDirectory = letsEncryptStaging
	}
	if err := c.Validate(); err != nil {
		s.showCertificate(w, r, http.StatusBadRequest, c, err.Error())
		return
	}
	changes := settingChanges(old, c)
	if len(readPEM(r, "cert_pem")) > 0 || len(readPEM(r, "key_pem")) > 0 {
		changes = append(changes, store.ApprovalChange{Label: "Certificate", To: "changed"})
	}
	if s.holdForApproval(w, r, approval{"settings.certificate", "change the console certificate", back, approvalState(old), changes}) {
		return
	}
	// From here it is finished also when the browser is closed (Let's Encrypt
	// takes a while): half of it would leave other files than settings.
	r = r.WithContext(context.WithoutCancel(r.Context()))
	var acmeCert, acmeKey []byte
	if c.Mode == "acme" {
		// port 80 must answer already for the HTTP check
		if c.Challenge == "http" {
			if err := s.Certs.apply(CertSettings{Mode: "acme", Hostname: c.Hostname, RedirectHTTP: true}); err != nil {
				s.certBack(r.Context(), old)
				s.showCertificate(w, r, http.StatusBadRequest, c, err.Error())
				return
			}
		}
		var err error
		if acmeCert, acmeKey, err = s.Certs.obtainACME(r.Context(), c, token, nil); err != nil {
			s.certBack(r.Context(), old)
			s.Certs.setErr(err.Error())
			s.showCertificate(w, r, http.StatusBadRequest, c, err.Error())
			return
		}
	}
	// That took a while: it is saved only if the administrator still is one, and
	// over the settings it was decided for.
	release, ok := s.takeTurn(r.Context())
	if !ok {
		s.certBack(r.Context(), old)
		s.redirectErr(w, r, back, msgTurnTaken)
		return
	}
	defer release()
	u, uerr := s.store.UserByID(r.Context(), userFrom(r).ID)
	now, cerr := s.certSettings(r.Context())
	if uerr != nil || cerr != nil || !u.IsAdmin() || u.Disabled || approvalState(now) != approvalState(old) || s.needsApproval(r) {
		s.certBack(r.Context(), old)
		s.redirectErr(w, r, back, "The certificate settings were changed meanwhile. Check them.")
		return
	}
	// files and settings change together (useRenewed looks at them)
	s.certSave.Lock()
	defer s.certSave.Unlock()
	switch c.Mode {
	case "upload":
		certPEM, keyPEM := readPEM(r, "cert_pem"), readPEM(r, "key_pem")
		if len(certPEM) == 0 && len(keyPEM) == 0 && old.Mode == "upload" {
			// keep the uploaded certificate, only other settings change
			cur := s.Certs.loadCert()
			if cur == nil || cur.Leaf == nil || cur.Leaf.VerifyHostname(c.Hostname) != nil {
				s.showCertificate(w, r, http.StatusBadRequest, c, "Upload a certificate that is valid for this name.")
				return
			}
			break
		}
		cert, err := parseKeyPair(certPEM, keyPEM, c.Hostname, s.now())
		if err != nil {
			s.showCertificate(w, r, http.StatusBadRequest, c, err.Error())
			return
		}
		if err := s.Certs.saveCert(certPEM, keyPEM); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "settings.certificate", "settings", "uploaded certificate for %s (%s, valid until %s)", c.Hostname, cert.Leaf.Issuer.CommonName, cert.Leaf.NotAfter.Format("2006-01-02"))
	case "acme":
		if err := s.Certs.saveCert(acmeCert, acmeKey); err != nil {
			_ = s.Certs.apply(old)
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "settings.certificate", "settings", "Let's Encrypt certificate for %s (%s check)", c.Hostname, c.Challenge)
	default:
		c = CertSettings{Mode: "self", Challenge: "http", RedirectHTTP: true}
		s.audit(r, "settings.certificate", "settings", "the console's own certificate")
	}
	if err := s.store.SetSetting(r.Context(), settingCert, c); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.Certs.setErr("")
	if err := s.Certs.apply(c); err != nil {
		s.Certs.setErr(err.Error())
		s.redirectErr(w, r, back, "Saved, but port 80 could not be opened: "+err.Error())
		return
	}
	if c.Mode == "self" {
		s.redirect(w, r, back, "The console uses its own certificate.")
		return
	}
	s.redirect(w, r, back, "The certificate is installed. Open the console under its name now.")
}

func (s *Server) handleCertificateRenew(w http.ResponseWriter, r *http.Request) {
	const back = "/settings/certificate"
	r = r.WithContext(context.WithoutCancel(r.Context())) // as in handleCertificateSave
	c, err := s.certSettings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if c.Mode != "acme" || s.Certs == nil {
		s.redirectErr(w, r, back, "No Let's Encrypt certificate is set up.")
		return
	}
	certPEM, keyPEM, err := s.Certs.obtainACME(r.Context(), c, s.cloudflareToken(c), nil)
	if err != nil {
		s.Certs.setErr(err.Error())
		s.redirectErr(w, r, back, err.Error())
		return
	}
	used, err := s.useRenewed(r.Context(), c, certPEM, keyPEM)
	if err != nil && !used {
		s.redirectErr(w, r, back, err.Error())
		return
	}
	if !used {
		s.redirectErr(w, r, back, "The certificate settings were changed meanwhile. Check them.")
		return
	}
	s.audit(r, "settings.certificate", "settings", "renewed the Let's Encrypt certificate for %s", c.Hostname)
	s.redirect(w, r, back, "The certificate is renewed.")
}

// CertificateCommand serves `passzit-server --certificate info|self` (the
// appliance's setup menu): it shows which certificate browsers get, or goes
// back to the self-signed one. The trusted files stay on disk.
func CertificateCommand(ctx context.Context, st *store.Store, dataDir, cmd string) (string, error) {
	var c CertSettings
	if err := st.GetSetting(ctx, settingCert, &c); err != nil {
		return "", err
	}
	switch cmd {
	case "info":
		if c.Mode != "upload" && c.Mode != "acme" {
			return "The console uses its own self-signed certificate. Set a trusted one in the web console under Settings → Certificate.", nil
		}
		certs := &Certs{dir: filepath.Join(dataDir, "tls")}
		k := certs.loadCert()
		if k == nil || k.Leaf == nil {
			return "Certificate setting: " + c.Mode + " for " + c.Hostname + ", but its files are missing; browsers get the self-signed certificate.", nil
		}
		how := "uploaded"
		if c.Mode == "acme" {
			how = "Let's Encrypt (" + c.Challenge + " check), renewed by itself"
		}
		return fmt.Sprintf("Certificate for %s: %s, issued by %s, valid until %s (%d days).", c.Hostname, how, k.Leaf.Issuer.CommonName,
			k.Leaf.NotAfter.Format("2006-01-02"), int(time.Until(k.Leaf.NotAfter).Hours()/24)), nil
	case "self":
		if err := st.SetSetting(ctx, settingCert, CertSettings{Mode: "self", Challenge: "http", RedirectHTTP: true}); err != nil {
			return "", err
		}
		_ = st.Audit(ctx, "-", "local", "settings.certificate", "settings", "back to the self-signed certificate from the command line")
		return "The console uses its self-signed certificate again. Restart the service if it is running.", nil
	}
	return "", fmt.Errorf("--certificate takes info or self")
}
