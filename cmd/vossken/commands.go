package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/devlancehq/vossken_core/protocol"
	"github.com/devlancehq/vossken_server/api"
	"github.com/devlancehq/vossken_server/auth"
	"github.com/devlancehq/vossken_server/config"
	"github.com/devlancehq/vossken_server/invite"
	"github.com/devlancehq/vossken_server/policy"
	"github.com/devlancehq/vossken_server/store"
	"github.com/devlancehq/vossken_server/store/sqlite"
	"github.com/devlancehq/vossken_server/tlsutil"
)

// DBFile is the database inside the data dir.
const DBFile = "vossken.db"

func apiVersion() int               { return protocol.APIVersion }
func configUsage() string           { return config.Usage() }
func dbPath(c config.Config) string { return filepath.Join(c.DataDir, DBFile) }

func openStore(ctx context.Context, c config.Config) (*sqlite.Store, error) {
	if err := tlsutil.PrepareDataDir(c.DataDir); err != nil {
		return nil, err
	}
	return sqlite.Open(ctx, dbPath(c))
}

// ---------------------------------------------------------------------------
// server start

// cmdServe runs the server until ctx ends. ready (tests) receives the listen address.
func cmdServe(ctx context.Context, args, environ []string, stdout, stderr io.Writer, ready chan<- string) error {
	c, err := config.Parse(args, environ)
	if err != nil {
		return err
	}
	if err := c.RequireOrigin(); err != nil {
		return err
	}
	st, err := openStore(ctx, c)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	now := time.Now
	cert, pin, err := tlsutil.Load(c.DataDir, c.TLSCert, c.TLSKey, c.Origin, now())
	if err != nil {
		return err
	}
	secret, err := tlsutil.LoadOrCreateSecret(c.DataDir)
	if err != nil {
		return err
	}
	pol, err := policy.New(c.SignUp, c.Limits)
	if err != nil {
		return err
	}
	au, err := auth.New(st, auth.Config{Origin: c.Origin, AccessTTL: c.AccessTTL, RefreshTTL: c.RefreshTTL}, now)
	if err != nil {
		return err
	}

	// Operator output (stdout): pin + setup link, and on the first start one invite. This is
	// the only place an invite token is ever printed by `server start`.
	fmt.Fprintf(stdout, "Vossken server %s · %s · sign-up: %s\n", version, c.Origin, c.SignUp)
	fmt.Fprintf(stdout, "pin: %s\n", pin)
	joinLink, err := protocol.SetupLink(c.Origin, pin, "")
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "setup link (join an existing vault): %s\n", joinLink)
	if c.SignUp == policy.SignUpInvite {
		inv, created, err := invite.New(st, now).EnsureFirst(ctx)
		if err != nil {
			return fmt.Errorf("first invite: %w", err)
		}
		if created {
			link, err := protocol.SetupLink(c.Origin, pin, inv.Token)
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "\nFirst start: set up your vault with this link (one use, valid until %s):\n%s\n\n",
				inv.ExpiresAt.UTC().Format(time.RFC3339), link)
			printQR(stdout, link)
			fmt.Fprintln(stdout, "\nMore invites: vossken server invite create")
		}
	}

	logger := slog.New(slog.NewTextHandler(stderr, nil))
	srv, err := api.New(api.Options{
		Store: st, Auth: au, Policy: pol, Secret: secret,
		MaxBodyBytes: c.MaxBodyBytes, MaxPullBytes: c.MaxPullBytes,
		RatePerIP: c.RatePerIP, RatePerVault: c.RatePerVault,
		Logger: logger, Now: now,
	})
	if err != nil {
		return err
	}

	hs := &http.Server{
		Handler:           srv.Handler(),
		TLSConfig:         tlsutil.ServerConfig(cert),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		// net/http's own messages (TLS handshake errors, ...) contain client IPs: dropped.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	ln, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go srv.Cleanup(ctx, time.Minute)

	errc := make(chan error, 1)
	go func() { errc <- hs.ServeTLS(ln, "", "") }()
	logger.Info("listening", "addr", ln.Addr().String())
	if ready != nil {
		ready <- ln.Addr().String()
	}
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer scancel()
	err = hs.Shutdown(sctx)
	logger.Info("stopped")
	return err
}

// ---------------------------------------------------------------------------
// invite

// takeFlag removes "-name v", "--name v", "-name=v" or "--name=v" from args.
func takeFlag(args []string, name string) (val string, found bool, rest []string, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		bare := strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-")
		if a == bare {
			rest = append(rest, a)
			continue
		}
		switch {
		case bare == name:
			if found || i+1 >= len(args) {
				return "", false, nil, fmt.Errorf("-%s needs one value", name)
			}
			val, found = args[i+1], true
			i++
		case strings.HasPrefix(bare, name+"="):
			if found {
				return "", false, nil, fmt.Errorf("-%s given twice", name)
			}
			val, found = strings.TrimPrefix(bare, name+"="), true
		default:
			rest = append(rest, a)
		}
	}
	return val, found, rest, nil
}

func cmdInvite(ctx context.Context, args, environ []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: vossken server invite create | ls | rm <id>")
	}
	sub, args := args[0], args[1:]
	switch sub {
	case "create":
		return inviteCreate(ctx, args, environ, stdout)
	case "ls", "list":
		return inviteList(ctx, args, environ, stdout)
	case "rm", "remove":
		if len(args) == 0 || strings.HasPrefix(args[0], "-") {
			return errors.New("usage: vossken server invite rm <id>")
		}
		id, args := args[0], args[1:]
		if !invite.ValidID(id) {
			return errors.New("invite rm: not an invite id")
		}
		c, err := config.Parse(args, environ)
		if err != nil {
			return err
		}
		st, err := openStore(ctx, c)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()
		if err := invite.New(st, time.Now).Revoke(ctx, id); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return errors.New("invite rm: no unused invite with this id")
			}
			return err
		}
		fmt.Fprintf(stdout, "removed %s\n", id)
		return nil
	}
	return fmt.Errorf("invite: unknown command %q", sub)
}

func inviteCreate(ctx context.Context, args, environ []string, stdout io.Writer) error {
	exp, hasExp, args, err := takeFlag(args, "expires")
	if err != nil {
		return err
	}
	cnt, hasCnt, args, err := takeFlag(args, "count")
	if err != nil {
		return err
	}
	c, err := config.Parse(args, environ)
	if err != nil {
		return err
	}
	if err := c.RequireOrigin(); err != nil {
		return err
	}
	if c.SignUp != policy.SignUpInvite {
		return errors.New("invite create: sign-up is closed (VOSSKEN_SIGNUP)")
	}
	ttl := c.InviteTTL
	if hasExp {
		if ttl, err = config.ParseDuration(exp); err != nil || ttl < invite.MinTTL || ttl > invite.MaxTTL {
			return errors.New("invite create: --expires must be between 1h and 365d")
		}
	}
	count := 1
	if hasCnt {
		if count, err = strconv.Atoi(cnt); err != nil || count < 1 || count > invite.MaxCount {
			return fmt.Errorf("invite create: --count must be 1–%d", invite.MaxCount)
		}
	}
	pin, err := tlsutil.Pin(c.DataDir, c.TLSCert, c.TLSKey)
	if err != nil {
		return fmt.Errorf("pin: %w (start the server once first)", err)
	}
	st, err := openStore(ctx, c)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	created, err := invite.New(st, time.Now).Create(ctx, ttl, count)
	if err != nil {
		return err
	}
	for _, inv := range created {
		link, err := protocol.SetupLink(c.Origin, pin, inv.Token)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "invite %s · one use · valid until %s\n%s\n", inv.ID, inv.ExpiresAt.UTC().Format(time.RFC3339), link)
		if count == 1 {
			fmt.Fprintln(stdout)
			printQR(stdout, link)
		}
	}
	fmt.Fprintln(stdout, "\nThe link is shown only now; it is not stored on the server.")
	return nil
}

func inviteList(ctx context.Context, args, environ []string, stdout io.Writer) error {
	c, err := config.Parse(args, environ)
	if err != nil {
		return err
	}
	st, err := openStore(ctx, c)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	list, err := invite.New(st, time.Now).List(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tCREATED\tEXPIRES\tSTATUS")
	for _, inv := range list {
		status := "unused"
		switch {
		case !inv.UsedAt.IsZero():
			status = "used " + inv.UsedAt.UTC().Format(time.RFC3339)
		case !inv.ExpiresAt.After(now):
			status = "expired"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", inv.ID, inv.CreatedAt.UTC().Format(time.RFC3339),
			inv.ExpiresAt.UTC().Format(time.RFC3339), status)
	}
	return tw.Flush()
}

// ---------------------------------------------------------------------------
// device: ls / rm by ID; IDs and days only, never names

// cmdDevices: `device ls <vault-id>` / `device rm <vault-id> <device-id>`. For an admin
// without a device in hand. rm signs the device out of sync. Revoking ends the device's sessions; its later logins get
// DEVICE_REVOKED. IDs come from the command line only and never go into an error text.
func cmdDevices(ctx context.Context, args, environ []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: vossken server device ls <vault-id> | rm <vault-id> <device-id>")
	}
	sub, args := args[0], args[1:]
	sub = map[string]string{"ls": "ls", "list": "ls", "rm": "rm", "remove": "rm"}[sub]
	if sub == "" {
		return errors.New("device: ls or rm")
	}
	var ids []string
	need := map[string]int{"ls": 1, "rm": 2}[sub]
	for len(ids) < need && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		ids, args = append(ids, args[0]), args[1:]
	}
	if len(ids) != need {
		if sub == "ls" {
			return errors.New("usage: vossken server device ls <vault-id>")
		}
		return errors.New("usage: vossken server device rm <vault-id> <device-id>")
	}
	for _, id := range ids {
		if protocol.ValidateID(id) != nil {
			return fmt.Errorf("device %s: not an ID (32 lowercase hex characters)", sub)
		}
	}
	c, err := config.Parse(args, environ)
	if err != nil {
		return err
	}
	st, err := openStore(ctx, c)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	if _, err := st.Vault(ctx, ids[0]); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("device %s: no vault with this ID", sub)
		}
		return err
	}
	if sub == "rm" {
		if err := st.RevokeDevice(ctx, ids[0], ids[1], time.Now()); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return errors.New("device rm: this vault has no device with this ID")
			}
			return err
		}
		fmt.Fprintln(stdout, "signed out of sync (its local copy is not touched)")
		return nil
	}
	list, err := st.Devices(ctx, ids[0])
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "DEVICE\tCREATED\tLAST SEEN\tSTATUS")
	for _, d := range list {
		status := "active"
		if d.Revoked {
			status = "signed out"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", d.ID, d.CreatedDay, d.LastSeenDay, status)
	}
	return tw.Flush()
}

// ---------------------------------------------------------------------------
// pin, backup, healthcheck

func cmdPin(args, environ []string, stdout io.Writer) error {
	c, err := config.Parse(args, environ)
	if err != nil {
		return err
	}
	pin, err := tlsutil.Pin(c.DataDir, c.TLSCert, c.TLSKey)
	if err != nil {
		return fmt.Errorf("pin: %w (start the server once first)", err)
	}
	fmt.Fprintf(stdout, "pin: %s\n", pin)
	if c.Origin != "" {
		link, err := protocol.SetupLink(c.Origin, pin, "")
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "setup link: %s\n", link)
	}
	return nil
}

func cmdBackup(ctx context.Context, args, environ []string, stdout io.Writer) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: vossken server backup <file>")
	}
	dst, args := args[0], args[1:]
	c, err := config.Parse(args, environ)
	if err != nil {
		return err
	}
	st, err := openStore(ctx, c)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	if err := st.Backup(ctx, dst); err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	fmt.Fprintf(stdout, "backup written to %s\n", dst)
	return nil
}

// cmdHealthcheck calls GET /v1/health on the local listen address over TLS, checking the
// pin (the certificate's names are not checked: the pin is the identity).
func cmdHealthcheck(ctx context.Context, args, environ []string) error {
	c, err := config.Parse(args, environ)
	if err != nil {
		return err
	}
	pin, err := tlsutil.Pin(c.DataDir, c.TLSCert, c.TLSKey)
	if err != nil {
		return err
	}
	addr, err := localAddr(c.Listen)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: true, //nolint:gosec // G402: replaced by the pin check in VerifyConnection (the pin is the identity)
				VerifyConnection: func(cs tls.ConnectionState) error {
					if len(cs.PeerCertificates) == 0 || protocol.PinFromSPKI(cs.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin {
						return errors.New("pin mismatch")
					}
					return nil
				},
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+protocol.PathHealth, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	if resp.StatusCode != http.StatusOK || string(b) != "ok" {
		return fmt.Errorf("unhealthy: HTTP %d", resp.StatusCode)
	}
	return nil
}

// localAddr turns a listen address into one to dial on this machine.
func localAddr(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", err
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return net.JoinHostPort(host, port), nil
}
