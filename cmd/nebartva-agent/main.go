// Command nebartva-agent gives an MCP client an agent identity without an
// agent runtime that mints one itself.
//
//	nebartva-agent keygen -out agent-key.pem
//	nebartva-agent pubkey -key agent-key.pem
//	nebartva-agent session -key agent-key.pem -agent ID -runtime ID -dir DIR
//
// keygen writes a new ML-DSA-65 private key (PKCS #8 PEM, mode 0600) and
// prints its public key, the value to register in Nebartva. session keeps a
// directory of short-lived credentials current for nebartva-mcp-proxy and
// the request signer, rewriting them before they expire. It prints the
// environment the proxy needs and runs until it is stopped.
package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/securefile"
	"github.com/carlos-sarmiento/nebartva/internal/signingkey"
	"github.com/carlos-sarmiento/nebartva/pkg/nebartvamint"
)

const (
	// Session file names inside -dir.
	SessionTokenFile     = "session-token"
	ApprovalAssertion    = "approval-assertion"
	SessionAssertionFile = "session-assertion"

	// assertionLifetime is the longest lifetime Nebartva accepts.
	assertionLifetime = time.Duration(nebartvamint.MaximumSessionLife) * time.Second
	// The V1 session token is accepted for one hour after it was issued.
	tokenLifetime = time.Hour
	maxKeyBytes   = 16 * 1024
)

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "nebartva-agent:", err)
		os.Exit(1)
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage:
  nebartva-agent keygen -out FILE
  nebartva-agent pubkey -key FILE
  nebartva-agent session -key FILE -agent ID -runtime ID -dir DIR
        [-session ID] [-channel operator | webhook:ID] [-refresh 4m] [-once]
`)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		usage(stderr)
		return errors.New("a command is required")
	}
	switch args[0] {
	case "keygen":
		return keygen(args[1:], stdout)
	case "pubkey":
		return pubkey(args[1:], stdout)
	case "session":
		return session(ctx, args[1:], stdout, stderr)
	case "-h", "-help", "--help", "help":
		usage(stdout)
		return nil
	}
	usage(stderr)
	return fmt.Errorf("unknown command %q", args[0])
}

func parse(name string, args []string, define func(*flag.FlagSet)) error {
	flags := flag.NewFlagSet("nebartva-agent "+name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	define(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	return nil
}

func keygen(args []string, stdout io.Writer) error {
	var out string
	if err := parse("keygen", args, func(f *flag.FlagSet) { f.StringVar(&out, "out", "", "private key file to create") }); err != nil {
		return err
	}
	if out == "" {
		return errors.New("-out is required")
	}
	key, err := nebartvamint.GenerateKey()
	if err != nil {
		return err
	}
	data, err := signingkey.MarshalPrivateKeyPEM(key)
	if err != nil {
		return err
	}
	// O_EXCL: never overwrite an existing key.
	file, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create key file: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, nebartvamint.PublicKey(key.Public()))
	return err
}

func pubkey(args []string, stdout io.Writer) error {
	var path string
	if err := parse("pubkey", args, func(f *flag.FlagSet) { f.StringVar(&path, "key", "", "private key file") }); err != nil {
		return err
	}
	key, err := loadKey(path)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, nebartvamint.PublicKey(key.Public()))
	return err
}

// loadKey reads a protected ML-DSA-65 private key. Ed25519 keys are refused:
// new agents use ML-DSA-65 only.
func loadKey(path string) (crypto.Signer, error) {
	if path == "" {
		return nil, errors.New("-key is required")
	}
	data, err := securefile.ReadProtected(path, maxKeyBytes)
	if err != nil {
		return nil, errors.New("key file must be a regular file with mode 0600 or stricter")
	}
	key, err := signingkey.ParsePrivateKeyPEM(data)
	if err != nil || signingkey.SignerAlgorithm(key) != signingkey.AlgorithmMLDSA65 {
		return nil, errors.New("key file must hold one ML-DSA-65 PKCS #8 private key")
	}
	return key, nil
}

type sessionConfig struct {
	key       crypto.Signer
	agentID   string
	runtimeID string
	sessionID string
	dir       string
	channel   *nebartvamint.Channel
	refresh   time.Duration
}

func parseChannel(value string) (*nebartvamint.Channel, error) {
	switch {
	case value == "" || value == "operator":
		channel := nebartvamint.OperatorChannel
		return &channel, nil
	case strings.HasPrefix(value, "webhook:"):
		channel := nebartvamint.WebhookChannel(strings.TrimPrefix(value, "webhook:"))
		return &channel, nil
	}
	return nil, errors.New("-channel must be operator or webhook:ID")
}

func session(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var keyPath, channel string
	var once bool
	cfg := sessionConfig{}
	err := parse("session", args, func(f *flag.FlagSet) {
		f.StringVar(&keyPath, "key", "", "ML-DSA-65 private key file")
		f.StringVar(&cfg.agentID, "agent", "", "registered agent ID")
		f.StringVar(&cfg.runtimeID, "runtime", "", "runtime ID the request signer allows")
		f.StringVar(&cfg.sessionID, "session", "", "session ID (default: random)")
		f.StringVar(&cfg.dir, "dir", "", "directory for the session files")
		f.StringVar(&channel, "channel", "operator", "approval channel")
		f.DurationVar(&cfg.refresh, "refresh", 4*time.Minute, "rewrite interval")
		f.BoolVar(&once, "once", false, "write the files once and exit")
	})
	if err != nil {
		return err
	}
	if cfg.key, err = loadKey(keyPath); err != nil {
		return err
	}
	if cfg.channel, err = parseChannel(channel); err != nil {
		return err
	}
	if cfg.agentID == "" || cfg.runtimeID == "" || cfg.dir == "" {
		return errors.New("-agent, -runtime and -dir are required")
	}
	// Leave a minute of margin so a credential read just before a rewrite
	// is still valid when it reaches Nebartva.
	if cfg.refresh < 10*time.Second || cfg.refresh > assertionLifetime-time.Minute {
		return errors.New("-refresh must be between 10s and 9m")
	}
	if cfg.sessionID == "" {
		raw := make([]byte, 18)
		if _, err := rand.Read(raw); err != nil {
			return err
		}
		cfg.sessionID = "session-" + base64.RawURLEncoding.EncodeToString(raw)
	}
	if err := os.MkdirAll(cfg.dir, 0o700); err != nil {
		return err
	}
	if err := cfg.write(time.Now()); err != nil {
		return err
	}
	dir, err := filepath.Abs(cfg.dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "AGENT_SESSION_TOKEN_FILE=%s\n", filepath.Join(dir, SessionTokenFile))
	fmt.Fprintf(stdout, "NEBARTVA_APPROVAL_ASSERTION_FILE=%s\n", filepath.Join(dir, ApprovalAssertion))
	fmt.Fprintf(stdout, "NEBARTVA_SESSION_ASSERTION_FILE=%s\n", filepath.Join(dir, SessionAssertionFile))
	if once {
		return nil
	}
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ticker := time.NewTicker(cfg.refresh)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-ticker.C:
			if err := cfg.write(now); err != nil {
				// Keep trying: the files written last time stay valid for a while.
				fmt.Fprintln(stderr, "nebartva-agent: refresh failed:", err)
			}
		}
	}
}

// write mints the three credentials for one instant and replaces each file
// atomically, so a reader sees the old or the new value, never a partial one.
func (c sessionConfig) write(now time.Time) error {
	issued := now.Unix()
	expires := now.Add(assertionLifetime).Unix()
	token, err := nebartvamint.AgentSession(c.key, nebartvamint.AgentSessionClaims{AgentID: c.agentID, SessionID: c.sessionID, IssuedAt: issued})
	if err != nil {
		return err
	}
	approval, err := nebartvamint.ApprovalSession(c.key, nebartvamint.ApprovalSessionClaims{AgentID: c.agentID, SessionID: c.sessionID, RuntimeID: c.runtimeID, IssuedAt: issued, ExpiresAt: expires, ApprovalChannel: c.channel})
	if err != nil {
		return err
	}
	assertion, err := nebartvamint.LocalSession(c.key, nebartvamint.LocalSessionClaims{AgentID: c.agentID, SessionID: c.sessionID, RuntimeID: c.runtimeID, IssuedAt: issued, ExpiresAt: expires, ApprovalChannel: c.channel})
	if err != nil {
		return err
	}
	for name, value := range map[string]string{SessionTokenFile: token, ApprovalAssertion: approval, SessionAssertionFile: assertion} {
		if err := replaceFile(filepath.Join(c.dir, name), value+"\n"); err != nil {
			return err
		}
	}
	return nil
}

func replaceFile(path, value string) error {
	file, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.WriteString(value); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}
