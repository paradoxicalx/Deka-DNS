package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/deka-dns/deka-dns/internal/alerts"
	"github.com/deka-dns/deka-dns/internal/api"
	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/blockpage"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/provisioner"
	"github.com/deka-dns/deka-dns/internal/rpz"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/syncer"
	"github.com/deka-dns/deka-dns/internal/telemetry"
	"github.com/deka-dns/deka-dns/internal/terminal"
	"github.com/deka-dns/deka-dns/internal/tlsmanager"
	"github.com/deka-dns/deka-dns/internal/unbound"
	"github.com/deka-dns/deka-dns/internal/updater"
	"gopkg.in/yaml.v3"
)

// Version is overridden at build time via -ldflags "-X main.Version=...".
var Version = "0.1.0-dev"

const defaultSessionTTL = 24 * time.Hour

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "serve":
		return runServe(args[1:], stdout, stderr)
	case "join":
		return runJoin(args[1:], stdout, stderr)
	case "reset-admin":
		return runResetAdmin(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintf(stdout, "deka-dns %s\n", Version)
		return 0
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: deka-dns <subcommand> [flags]")
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  serve        Start the control-plane HTTPS/mTLS server and cluster gossip")
	fmt.Fprintln(w, "  join         Join an existing cluster using a bootstrap join token")
	fmt.Fprintln(w, "  reset-admin  Create or reset an admin user password in the local store")
	fmt.Fprintln(w, "  version      Print version information")
}

func runServe(args []string, stdout, stderr io.Writer) int {
	cfg, exitCode := parseServeConfig(args, stderr)
	if exitCode != 0 {
		return exitCode
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	node, err := startNode(ctx, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "start node: %v\n", err)
		return 1
	}
	defer node.Shutdown()

	fmt.Fprintf(stdout, "deka-dns %s listening on https://%s (node_id=%s, cluster_id=%s)\n",
		Version, node.Addr, node.NodeID, node.ClusterID)

	<-ctx.Done()
	node.Shutdown()
	return 0
}

func parseServeConfig(args []string, stderr io.Writer) (config.Config, int) {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		configPath     string
		dataDir        string
		listenAddr     string
		advAddr        string
		nodeName       string
		nodeRole       string
		edgeSocket     string
		edgeDNS        string
		unboundAddr    string
		unboundCtrl    string
		unboundConf    string
		blockPage      bool
		blockPageHTTP  string
		blockPageHTTPS string
	)
	fs.StringVar(&configPath, "config", "", "path to YAML configuration file")
	fs.StringVar(&dataDir, "data-dir", "", "data directory for SQLite DB and PKI material")
	fs.StringVar(&listenAddr, "listen", "", "control-plane HTTPS/mTLS listen address (default :8443)")
	fs.StringVar(&advAddr, "advertise", "", "cluster-reachable host:port address for peer gossip")
	fs.StringVar(&nodeName, "name", "", "human-readable node hostname")
	fs.StringVar(&nodeRole, "role", "", "node replication role (rpz_puller|rpz_mirror|resolver)")
	fs.StringVar(&edgeSocket, "edge-socket", "", "Unix IPC socket path for deka-edge")
	fs.StringVar(&edgeDNS, "edge-dns", "", "DNS address for local dig queries (default 127.0.0.1:53)")
	fs.StringVar(&unboundAddr, "unbound-addr", "", "loopback Unbound recursive listener address")
	fs.StringVar(&unboundCtrl, "unbound-control", "", "loopback unbound-control address")
	fs.StringVar(&unboundConf, "unbound-conf", "", "managed Unbound config drop-in path")
	fs.BoolVar(&blockPage, "blockpage", false, "enable built-in walled-garden block page HTTP/HTTPS listeners")
	fs.StringVar(&blockPageHTTP, "blockpage-http", "", "block page HTTP listen address (default :80)")
	fs.StringVar(&blockPageHTTPS, "blockpage-https", "", "block page HTTPS listen address (default :443)")

	if err := fs.Parse(args); err != nil {
		return config.Config{}, 2
	}

	roleSet := false
	blockPageSet := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "role":
			roleSet = true
		case "blockpage":
			blockPageSet = true
		}
	})

	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "load config: %v\n", err)
		return config.Config{}, 1
	}
	if dataDir != "" {
		cfg.DataDir = dataDir
	}
	if listenAddr != "" {
		cfg.ListenAddr = listenAddr
	}
	if advAddr != "" {
		cfg.AdvertiseAddr = advAddr
	}
	if nodeName != "" {
		cfg.NodeName = nodeName
	}
	if nodeRole != "" {
		cfg.NodeRole = config.NodeRole(nodeRole)
	}
	if edgeSocket != "" {
		cfg.EdgeSocketPath = edgeSocket
	}
	if edgeDNS != "" {
		cfg.EdgeDNSAddr = edgeDNS
	}
	if unboundAddr != "" {
		cfg.UnboundAddr = unboundAddr
	}
	if unboundCtrl != "" {
		cfg.UnboundControlAddr = unboundCtrl
	}
	if unboundConf != "" {
		cfg.UnboundConfPath = unboundConf
	}
	if blockPageSet {
		cfg.BlockPageEnabled = blockPage
	}
	if blockPageHTTP != "" {
		cfg.BlockPageHTTPAddr = blockPageHTTP
	}
	if blockPageHTTPS != "" {
		cfg.BlockPageHTTPSAddr = blockPageHTTPS
	}

	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "invalid config: %v\n", err)
		return config.Config{}, 1
	}
	if !roleSet {
		if configPath == "" {
			if _, statErr := os.Stat(filepath.Join(cfg.DataDir, "pki", "ca.crt")); statErr == nil {
				cfg.NodeRole = ""
			}
		} else {
			raw, readErr := os.ReadFile(configPath)
			if readErr != nil {
				fmt.Fprintf(stderr, "read config: %v\n", readErr)
				return config.Config{}, 1
			}
			var rawRole struct {
				NodeRole *string `yaml:"node_role"`
			}
			if yamlErr := yaml.Unmarshal(raw, &rawRole); yamlErr != nil {
				fmt.Fprintf(stderr, "parse config: %v\n", yamlErr)
				return config.Config{}, 1
			}
			if rawRole.NodeRole == nil || strings.TrimSpace(*rawRole.NodeRole) == "" {
				cfg.NodeRole = ""
			}
		}
	}
	return cfg, 0
}

func runJoin(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	fs.SetOutput(stderr)

	def := config.Default()
	var (
		token    string
		dataDir  string
		nodeName string
		advAddr  string
		nodeRole string
	)
	fs.StringVar(&token, "token", "", "bootstrap cluster join token (deka_join_...)")
	fs.StringVar(&dataDir, "data-dir", def.DataDir, "data directory for SQLite DB and PKI material")
	fs.StringVar(&nodeName, "name", "", "human-readable node hostname (defaults to system hostname)")
	fs.StringVar(&advAddr, "advertise", "", "cluster-reachable host:port address for this node")
	fs.StringVar(&nodeRole, "role", string(def.NodeRole), "node replication role (rpz_puller|rpz_mirror|resolver)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(token) == "" {
		fmt.Fprintln(stderr, "join failed: --token is required")
		return 2
	}
	if strings.TrimSpace(nodeName) == "" {
		nodeName = defaultNodeName()
	}
	if strings.TrimSpace(advAddr) == "" {
		fmt.Fprintln(stderr, "join failed: --advertise is required")
		return 2
	}

	nodeID, err := cluster.JoinCluster(
		context.Background(),
		strings.TrimSpace(token),
		strings.TrimSpace(dataDir),
		strings.TrimSpace(nodeName),
		strings.TrimSpace(advAddr),
		config.NodeRole(strings.TrimSpace(nodeRole)),
	)
	if err != nil {
		fmt.Fprintf(stderr, "join failed: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "joined cluster successfully (node_id=%s, data_dir=%s)\n", nodeID, dataDir)
	return 0
}

// stdinReader is where --password-stdin reads from; tests replace it.
var stdinReader io.Reader = os.Stdin

func runResetAdmin(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reset-admin", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		dataDir       string
		username      string
		password      string
		passwordStdin bool
	)
	fs.StringVar(&dataDir, "data-dir", config.Default().DataDir, "data directory containing deka-dns.db")
	fs.StringVar(&username, "username", "admin", "admin username to create or reset")
	fs.StringVar(&password, "password", "", "new plaintext password for the admin user (visible in the process list; prefer --password-stdin)")
	fs.BoolVar(&passwordStdin, "password-stdin", false, "read the new password from standard input")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	dataDir = strings.TrimSpace(dataDir)
	username = strings.TrimSpace(username)
	if dataDir == "" {
		fmt.Fprintln(stderr, "reset-admin failed: --data-dir must not be empty")
		return 2
	}
	if username == "" {
		fmt.Fprintln(stderr, "reset-admin failed: --username must not be empty")
		return 2
	}
	switch {
	case passwordStdin && password != "":
		fmt.Fprintln(stderr, "reset-admin failed: use either --password or --password-stdin, not both")
		return 2
	case passwordStdin:
		line, err := bufio.NewReader(io.LimitReader(stdinReader, 4096)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			fmt.Fprintf(stderr, "reset-admin failed: read password from stdin: %v\n", err)
			return 2
		}
		password = strings.TrimRight(line, "\r\n")
	case password != "":
		fmt.Fprintln(stderr, "warning: --password is visible in the process list and shell history; use --password-stdin instead")
	}
	if password == "" {
		fmt.Fprintln(stderr, "reset-admin failed: the password must not be empty")
		return 2
	}

	ctx := context.Background()
	st, err := store.Open(filepath.Join(dataDir, "deka-dns.db"))
	if err != nil {
		fmt.Fprintf(stderr, "reset-admin failed: open store: %v\n", err)
		return 1
	}
	defer st.Close()

	user, err := resetAdminUser(ctx, st, username, password)
	if err != nil {
		fmt.Fprintf(stderr, "reset-admin failed: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "admin user %q updated (id=%s)\n", user.Username, user.ID)
	return 0
}

func resetAdminUser(ctx context.Context, st *store.Store, username, password string) (store.User, error) {
	hash, err := auth.HashPassword(password)
	if err != nil {
		return store.User{}, fmt.Errorf("hash password: %w", err)
	}
	lamport, err := st.NextLamport(ctx)
	if err != nil {
		return store.User{}, fmt.Errorf("advance lamport clock: %w", err)
	}

	updatedBy := "cli-reset-admin"
	if nodeID, ok, err := st.GetMeta(ctx, "node_id"); err == nil && ok && strings.TrimSpace(nodeID) != "" {
		updatedBy = strings.TrimSpace(nodeID)
	}

	existing, err := st.GetUserByUsername(ctx, username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return store.User{}, fmt.Errorf("lookup user %q: %w", username, err)
	}

	userID := existing.ID
	if errors.Is(err, store.ErrNotFound) || userID == "" {
		userID, err = newUUIDv4()
		if err != nil {
			return store.User{}, err
		}
	}

	u := store.User{
		ID:             userID,
		Username:       username,
		PasswordHash:   hash,
		Role:           string(auth.RoleAdmin),
		Disabled:       false,
		UpdatedLamport: lamport,
		UpdatedBy:      updatedBy,
		Deleted:        false,
	}
	if err := st.UpsertUser(ctx, u); err != nil {
		return store.User{}, fmt.Errorf("upsert user %q: %w", username, err)
	}
	return u, nil
}

type runningNode struct {
	Addr      string
	NodeID    string
	ClusterID string

	BlockPage *blockpage.Server

	bpMu         sync.RWMutex
	blockPageErr error

	store       *store.Store
	listener    net.Listener
	httpSrv     *http.Server
	streamHub   *telemetry.StreamHub
	provJM      *provisioner.JobManager
	hbCancel    context.CancelFunc
	flushCancel context.CancelFunc
	pipelineWg  sync.WaitGroup
	wg          sync.WaitGroup
	stopOnce    sync.Once
}

func (n *runningNode) setBlockPageErr(err error) {
	n.bpMu.Lock()
	defer n.bpMu.Unlock()
	n.blockPageErr = err
}

func (n *runningNode) BlockPageError() error {
	n.bpMu.RLock()
	defer n.bpMu.RUnlock()
	return n.blockPageErr
}

func (n *runningNode) Shutdown() {
	if n == nil {
		return
	}
	n.stopOnce.Do(func() {
		if n.hbCancel != nil {
			n.hbCancel()
		}
		if n.provJM != nil {
			n.provJM.Shutdown()
		}
		n.pipelineWg.Wait()
		if n.streamHub != nil {
			n.streamHub.Close()
		}
		if n.httpSrv != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			if err := n.httpSrv.Shutdown(shutCtx); err != nil {
				// Graceful drain timed out (for example hijacked WebSockets or slow clients):
				// force-close remaining connections so shutdown cannot hang on them.
				_ = n.httpSrv.Close()
			}
			cancel()
		}
		if n.listener != nil {
			_ = n.listener.Close()
		}
		if n.flushCancel != nil {
			n.flushCancel()
		}
		n.wg.Wait()
		if n.store != nil {
			_ = n.store.Close()
		}
	})
}

func startNode(ctx context.Context, cfg config.Config) (*runningNode, error) {
	cfg = applyConfigDefaults(cfg)
	checkCfg := cfg
	if checkCfg.NodeRole == "" {
		checkCfg.NodeRole = config.Default().NodeRole
	}
	if err := checkCfg.Validate(); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}

	st, err := store.Open(filepath.Join(cfg.DataDir, "deka-dns.db"))
	if err != nil {
		return nil, err
	}
	cleanupStore := true
	defer func() {
		if cleanupStore {
			_ = st.Close()
		}
	}()

	pkiDir := filepath.Join(cfg.DataDir, "pki")
	bundle, nodeID, clusterID, jwtSecret, nodeName, role, err := ensureNodeIdentity(ctx, st, pkiDir, cfg)
	if err != nil {
		return nil, err
	}
	cfg.NodeRole = role
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	edgeClient := edge.NewClient(cfg.EdgeSocketPath, cfg.PeerTimeout)
	komdigiSyncer := rpz.NewSyncer(cfg.DataDir, nodeID, st)
	unboundMgr := unbound.NewManager(cfg.UnboundConfPath, cfg.UnboundControlAddr, cfg.UnboundAddr, st, nil, nil)
	bpCfg := loadInitialBlockPageConfig(ctx, st)
	bpSrv, err := blockpage.NewServer(bpCfg)
	if err != nil {
		bpCfg = blockpage.DefaultConfig()
		bpSrv, err = blockpage.NewServer(bpCfg)
		if err != nil {
			return nil, fmt.Errorf("init block page server: %w", err)
		}
	}

	fallbackPair, fbErr := buildNodeFallbackTLSCert(bundle)
	var fallbackPtr *tls.Certificate
	if fbErr == nil {
		fallbackPtr = &fallbackPair
	}
	http01Addr := strings.TrimSpace(cfg.BlockPageHTTPAddr)
	if http01Addr == "" {
		http01Addr = ":80"
	}
	tlsMgr, err := tlsmanager.New(tlsmanager.Options{
		DataDir:              cfg.DataDir,
		FallbackCert:         fallbackPtr,
		StaticCustomCertPath: cfg.CustomTLSCert,
		StaticCustomKeyPath:  cfg.CustomTLSKey,
		HTTP01Addr:           http01Addr,
		ExternalHTTPActive: func() bool {
			return bpSrv.HTTPAddr() != ""
		},
		OnCertUpdated: func(certPath, keyPath string) error {
			rCtx, rCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer rCancel()
			return edgeClient.ReloadTLS(rCtx, certPath, keyPath)
		},
	})
	if err != nil {
		return nil, fmt.Errorf("init TLS manager: %w", err)
	}
	bpSrv.SetACMEChallengeHandler(tlsMgr.HandleHTTP01)

	tlsCfg, err := pki.NewDynamicSNITLSConfig(bundle, tlsMgr.GetCertificate)
	if err != nil {
		return nil, fmt.Errorf("build SNI TLS config: %w", err)
	}

	ln, err := tls.Listen("tcp", cfg.ListenAddr, tlsCfg)
	if err != nil {
		return nil, fmt.Errorf("listen TLS %q: %w", cfg.ListenAddr, err)
	}
	cleanupListener := true
	defer func() {
		if cleanupListener {
			_ = ln.Close()
		}
	}()

	advertiseAddr, err := resolveAndPersistAdvertiseAddr(ctx, st, cfg.AdvertiseAddr, ln.Addr().String())
	if err != nil {
		return nil, err
	}
	if err := upsertSelfPeer(ctx, st, nodeID, nodeName, advertiseAddr, role); err != nil {
		return nil, err
	}

	tm := auth.NewTokenManager([]byte(jwtSecret), defaultSessionTTL)
	mgr := cluster.NewManager(st, bundle, nodeID, clusterID, nodeName, advertiseAddr, role, cfg.PeerTimeout)
	srv, err := api.NewServer(st, bundle, tm, mgr, cfg.PeerTimeout)
	if err != nil {
		return nil, fmt.Errorf("init API server: %w", err)
	}
	srv.SetAppVersion(Version)
	srv.SetDataDir(cfg.DataDir)
	srv.SetTLSManager(tlsMgr)
	srv.SetUpdater(updater.NewService(updater.Config{
		CurrentVersion: Version,
		Repo:           cfg.UpdateRepo,
		Token:          cfg.UpdateToken,
		DataDir:        cfg.DataDir,
		InstallDir:     cfg.UpdateInstallDir,
		CheckTTL:       cfg.UpdateCheckInterval,
		Enabled:        true,
		OnSelfRestart: func() {
			_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		},
	}))
	srv.SetPowerController(api.NewSystemdPowerController(func() {
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
	}))
	srv.SetTerminalSpawner(terminal.NewLocalSpawner())

	coord := syncer.NewCoordinator(cfg.DataDir, st, mgr, bundle, edgeClient, komdigiSyncer, bpSrv, cfg.PeerTimeout)
	srv.SetDNSServices(&api.DNSServices{
		Edge:        edgeClient,
		EdgeDNSAddr: cfg.EdgeDNSAddr,
		RPZ:         komdigiSyncer,
		Unbound:     unboundMgr,
		BlockPage:   bpSrv,
		Syncer:      coord,
	})

	tCfg := loadInitialTelemetryConfig(ctx, st, cfg)
	agg := telemetry.NewAggregator(st, telemetry.DefaultTopKCap)
	sampler := telemetry.NewSampler(tCfg)
	writer := telemetry.NewQueryWriter(st, sampler, 500, time.Second, 30*time.Second)
	hub := telemetry.NewStreamHub(256)
	collector := telemetry.NewCollector(cfg.DataDir, st, edgeClient, unboundMgr, telemetry.NewDefaultHostStatsReader(), cfg.MetricsInterval)
	pipeline := telemetry.NewPipeline(edgeClient, agg, writer, hub, 2048, 250*time.Millisecond)
	dispatcher := alerts.NewHTTPWebhookDispatcher(5*time.Second, cfg.WebhookAllowPrivate)
	stateProv := alerts.NewStoreStateProvider(nodeID, st, collector, coord.ActiveRPZSources)
	stateProv.SetCertExpiryFunc(tlsMgr.CertExpiryDays)
	evaluator := alerts.NewEvaluator(st, stateProv, dispatcher)

	coord.SetTelemetrySampler(sampler)
	srv.SetTelemetryServices(&api.TelemetryServices{
		Collector:  collector,
		Aggregator: agg,
		Writer:     writer,
		StreamHub:  hub,
		Evaluator:  evaluator,
		Dispatcher: dispatcher,
	})

	provJM := provisioner.NewJobManager(
		provisioner.EngineConfig{ArtifactDir: cfg.ProvisionArtifactsDir},
		provisioner.SSHDialer{},
		st,
		mgr,
		cfg.PeerTimeout,
	)
	srv.SetProvisioner(provJM)

	hs := newControlPlaneHTTPServer(srv.Handler())
	hbCtx, hbCancel := context.WithCancel(ctx)
	flushCtx, flushCancel := context.WithCancel(context.WithoutCancel(ctx))

	rn := &runningNode{
		Addr:        ln.Addr().String(),
		NodeID:      nodeID,
		ClusterID:   clusterID,
		BlockPage:   bpSrv,
		store:       st,
		listener:    ln,
		httpSrv:     hs,
		streamHub:   hub,
		provJM:      provJM,
		hbCancel:    hbCancel,
		flushCancel: flushCancel,
	}

	rn.pipelineWg.Add(1)
	go func() {
		defer rn.pipelineWg.Done()
		pipeline.Start(hbCtx)
	}()

	rn.wg.Add(8)
	go func() {
		defer rn.wg.Done()
		if serveErr := hs.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) && !errors.Is(serveErr, net.ErrClosed) {
			_ = serveErr
		}
	}()
	go func() {
		defer rn.wg.Done()
		mgr.StartHeartbeat(hbCtx, cfg.HeartbeatInterval)
	}()
	go func() {
		defer rn.wg.Done()
		runRPZPollLoop(hbCtx, coord)
	}()
	go func() {
		defer rn.wg.Done()
		collector.Start(hbCtx)
	}()
	go func() {
		defer rn.wg.Done()
		evaluator.Start(hbCtx, cfg.AlertEvalInterval)
	}()
	go func() {
		defer rn.wg.Done()
		agg.Start(flushCtx, 10*time.Second)
	}()
	go func() {
		defer rn.wg.Done()
		writer.Start(flushCtx)
	}()
	go func() {
		defer rn.wg.Done()
		if stTLS := tlsMgr.Status(); stTLS.UsingCustomOrACME && stTLS.DoTEnabled {
			cPath, kPath := tlsMgr.CertPaths()
			rCtx, rCancel := context.WithTimeout(hbCtx, 3*time.Second)
			_ = edgeClient.ReloadTLS(rCtx, cPath, kPath)
			rCancel()
		}
		tlsMgr.RunRenewalLoop(hbCtx, 12*time.Hour)
	}()

	if cfg.BlockPageEnabled {
		if preflightErr := preflightBlockPage(cfg, bpCfg); preflightErr != nil {
			rn.setBlockPageErr(preflightErr)
			fmt.Fprintf(os.Stderr, "warning: blockpage listener skipped due to preflight error: %v\n", preflightErr)
		} else {
			rn.wg.Add(1)
			go func() {
				defer rn.wg.Done()
				if startErr := bpSrv.Start(hbCtx, cfg.BlockPageHTTPAddr, cfg.BlockPageHTTPSAddr); startErr != nil && hbCtx.Err() == nil {
					rn.setBlockPageErr(startErr)
					fmt.Fprintf(os.Stderr, "warning: blockpage listener stopped: %v\n", startErr)
				}
			}()
		}
	}

	cleanupListener = false
	cleanupStore = false
	return rn, nil
}

func buildNodeFallbackTLSCert(bundle *pki.Bundle) (tls.Certificate, error) {
	if bundle == nil {
		return tls.Certificate{}, errors.New("pki bundle must not be nil")
	}
	chainPEM := make([]byte, 0, len(bundle.NodeCertPEM)+1+len(bundle.CACertPEM))
	chainPEM = append(chainPEM, bundle.NodeCertPEM...)
	if len(chainPEM) > 0 && chainPEM[len(chainPEM)-1] != '\n' {
		chainPEM = append(chainPEM, '\n')
	}
	chainPEM = append(chainPEM, bundle.CACertPEM...)
	return tls.X509KeyPair(chainPEM, bundle.NodeKeyPEM)
}

func loadInitialTelemetryConfig(ctx context.Context, st *store.Store, cfg config.Config) telemetry.Config {
	base := telemetry.DefaultConfig()
	if mode := strings.TrimSpace(cfg.TelemetryMode); mode != "" {
		base.Mode = telemetry.SamplingMode(mode)
	}
	if cfg.TelemetryRawMaxPerSec > 0 {
		base.RawMaxPerSec = cfg.TelemetryRawMaxPerSec
	}
	if cfg.TelemetryRetentionHours > 0 {
		base.RawRetentionHours = cfg.TelemetryRetentionHours
	}
	if cfg.TelemetryMaxDBBytes > 0 {
		base.MaxDBBytes = cfg.TelemetryMaxDBBytes
	}
	if st == nil {
		return base
	}
	rawApplied, ok, err := st.GetMeta(ctx, "applied_policy_version")
	if err != nil || !ok {
		return base
	}
	appliedVer, err := strconv.ParseInt(strings.TrimSpace(rawApplied), 10, 64)
	if err != nil || appliedVer <= 0 {
		return base
	}
	pol, err := st.GetClusterPolicy(ctx, syncer.KeyTelemetryConfig)
	if err != nil || pol.Version > appliedVer {
		return base
	}
	trimmed := strings.TrimSpace(pol.PayloadJSON)
	if trimmed == "" || trimmed == "null" {
		return base
	}
	overlaid := telemetry.DefaultConfig()
	if err := json.Unmarshal([]byte(trimmed), &overlaid); err != nil {
		return base
	}
	return overlaid
}

func loadInitialBlockPageConfig(ctx context.Context, st *store.Store) blockpage.Config {
	cfg := blockpage.DefaultConfig()
	if st == nil {
		return cfg
	}
	pol, err := st.GetClusterPolicy(ctx, syncer.KeyBlockPageConfig)
	if err != nil {
		return cfg
	}
	if err := json.Unmarshal([]byte(pol.PayloadJSON), &cfg); err != nil {
		return blockpage.DefaultConfig()
	}
	return cfg
}

func preflightBlockPage(cfg config.Config, bpCfg blockpage.Config) error {
	if !bpCfg.Enabled {
		return nil
	}
	if err := blockpage.CheckPortAvailable(cfg.BlockPageHTTPAddr); err != nil {
		return fmt.Errorf("HTTP %s: %w", cfg.BlockPageHTTPAddr, err)
	}
	if bpCfg.HTTPSMode != blockpage.HTTPSDisabled && strings.TrimSpace(cfg.BlockPageHTTPSAddr) != "" {
		if err := blockpage.CheckPortAvailable(cfg.BlockPageHTTPSAddr); err != nil {
			return fmt.Errorf("HTTPS %s: %w", cfg.BlockPageHTTPSAddr, err)
		}
	}
	return nil
}

// runRPZPollLoop keeps every enabled RPZ source fresh. Each source has its own poll interval, so
// the loop only wakes once a second to ask the coordinator which sources are due; a node with no
// sources configured does nothing and opens no connection.
func runRPZPollLoop(ctx context.Context, coord *syncer.Coordinator) {
	if coord == nil {
		return
	}
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = coord.PullRPZSources(ctx, "system", syncer.SourceSelector{DueOnly: true})
		}
	}
}

func applyConfigDefaults(cfg config.Config) config.Config {
	def := config.Default()
	if strings.TrimSpace(cfg.DataDir) == "" {
		cfg.DataDir = def.DataDir
	}
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = def.ListenAddr
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = def.HeartbeatInterval
	}
	if cfg.PeerTimeout <= 0 {
		cfg.PeerTimeout = def.PeerTimeout
	}
	if strings.TrimSpace(cfg.EdgeSocketPath) == "" {
		cfg.EdgeSocketPath = def.EdgeSocketPath
	}
	if strings.TrimSpace(cfg.EdgeDNSAddr) == "" {
		cfg.EdgeDNSAddr = def.EdgeDNSAddr
	}
	if strings.TrimSpace(cfg.UnboundAddr) == "" {
		cfg.UnboundAddr = def.UnboundAddr
	}
	if strings.TrimSpace(cfg.UnboundControlAddr) == "" {
		cfg.UnboundControlAddr = def.UnboundControlAddr
	}
	if strings.TrimSpace(cfg.UnboundConfPath) == "" {
		cfg.UnboundConfPath = def.UnboundConfPath
	}
	if strings.TrimSpace(cfg.BlockPageHTTPAddr) == "" {
		cfg.BlockPageHTTPAddr = def.BlockPageHTTPAddr
	}
	if strings.TrimSpace(cfg.BlockPageHTTPSAddr) == "" {
		cfg.BlockPageHTTPSAddr = def.BlockPageHTTPSAddr
	}
	if strings.TrimSpace(cfg.TelemetryMode) == "" {
		cfg.TelemetryMode = def.TelemetryMode
	}
	if cfg.TelemetryRawMaxPerSec <= 0 {
		cfg.TelemetryRawMaxPerSec = def.TelemetryRawMaxPerSec
	}
	if cfg.TelemetryRetentionHours <= 0 {
		cfg.TelemetryRetentionHours = def.TelemetryRetentionHours
	}
	if cfg.TelemetryMaxDBBytes <= 0 {
		cfg.TelemetryMaxDBBytes = def.TelemetryMaxDBBytes
	}
	if cfg.MetricsInterval <= 0 {
		cfg.MetricsInterval = def.MetricsInterval
	}
	if cfg.AlertEvalInterval <= 0 {
		cfg.AlertEvalInterval = def.AlertEvalInterval
	}
	if strings.TrimSpace(cfg.ProvisionArtifactsDir) == "" {
		cfg.ProvisionArtifactsDir = def.ProvisionArtifactsDir
	}
	if strings.TrimSpace(cfg.UpdateRepo) == "" {
		if envRepo := strings.TrimSpace(os.Getenv("DEKA_GH_REPO")); envRepo != "" {
			cfg.UpdateRepo = envRepo
		} else {
			cfg.UpdateRepo = def.UpdateRepo
		}
	}
	if strings.TrimSpace(cfg.UpdateToken) == "" {
		cfg.UpdateToken = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}
	if strings.TrimSpace(cfg.UpdateInstallDir) == "" {
		cfg.UpdateInstallDir = def.UpdateInstallDir
	}
	if cfg.UpdateCheckInterval <= 0 {
		cfg.UpdateCheckInterval = def.UpdateCheckInterval
	}
	return cfg
}

func ensureNodeIdentity(
	ctx context.Context,
	st *store.Store,
	pkiDir string,
	cfg config.Config,
) (bundle *pki.Bundle, nodeID, clusterID, jwtSecret, nodeName string, role config.NodeRole, err error) {
	caPath := filepath.Join(pkiDir, "ca.crt")
	_, statErr := os.Stat(caPath)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return nil, "", "", "", "", "", fmt.Errorf("stat %s: %w", caPath, statErr)
	}

	nodeName = strings.TrimSpace(cfg.NodeName)
	role = cfg.NodeRole

	if errors.Is(statErr, os.ErrNotExist) {
		if role == "" {
			role = config.Default().NodeRole
		}
		clusterID, err = newUUIDv4()
		if err != nil {
			return nil, "", "", "", "", "", err
		}
		nodeID, err = newUUIDv4()
		if err != nil {
			return nil, "", "", "", "", "", err
		}
		jwtSecret, err = generateRandomHex(32)
		if err != nil {
			return nil, "", "", "", "", "", err
		}
		if nodeName == "" {
			nodeName = defaultNodeName()
		}

		advHost := strings.TrimSpace(cfg.AdvertiseAddr)
		if advHost == "" {
			advHost = cfg.ListenAddr
		}
		bundle, err = pki.InitClusterCA(pkiDir, clusterID, nodeID, advHost)
		if err != nil {
			return nil, "", "", "", "", "", fmt.Errorf("init cluster CA: %w", err)
		}

		meta := map[string]string{
			"node_id":                nodeID,
			"cluster_id":             clusterID,
			"jwt_secret":             jwtSecret,
			"node_name":              nodeName,
			"node_role":              string(role),
			"applied_policy_version": "0",
		}
		for k, v := range meta {
			if err := st.SetMeta(ctx, k, v); err != nil {
				return nil, "", "", "", "", "", err
			}
		}
		return bundle, nodeID, clusterID, jwtSecret, nodeName, role, nil
	}

	var ok bool
	nodeID, ok, err = st.GetMeta(ctx, "node_id")
	if err != nil || !ok || strings.TrimSpace(nodeID) == "" {
		return nil, "", "", "", "", "", fmt.Errorf("missing node_id in store metadata (err=%v)", err)
	}
	clusterID, ok, err = st.GetMeta(ctx, "cluster_id")
	if err != nil || !ok || strings.TrimSpace(clusterID) == "" {
		return nil, "", "", "", "", "", fmt.Errorf("missing cluster_id in store metadata (err=%v)", err)
	}
	jwtSecret, ok, err = st.GetMeta(ctx, "jwt_secret")
	if err != nil || !ok || strings.TrimSpace(jwtSecret) == "" {
		return nil, "", "", "", "", "", fmt.Errorf("missing jwt_secret in store metadata (err=%v)", err)
	}

	managedRaw, managedOK, _ := st.GetMeta(ctx, "node_config_managed")
	configManaged := managedOK && strings.TrimSpace(managedRaw) == "1"

	if configManaged {
		if storedName, nameOK, nameErr := st.GetMeta(ctx, "node_name"); nameErr == nil && nameOK && strings.TrimSpace(storedName) != "" {
			nodeName = strings.TrimSpace(storedName)
		}
		if storedRole, roleOK, roleErr := st.GetMeta(ctx, "node_role"); roleErr == nil && roleOK && strings.TrimSpace(storedRole) != "" {
			role = config.NodeRole(strings.TrimSpace(storedRole))
		}
	}

	if nodeName == "" {
		if storedName, nameOK, nameErr := st.GetMeta(ctx, "node_name"); nameErr == nil && nameOK && strings.TrimSpace(storedName) != "" {
			nodeName = strings.TrimSpace(storedName)
		} else {
			nodeName = defaultNodeName()
		}
	}
	if err := st.SetMeta(ctx, "node_name", nodeName); err != nil {
		return nil, "", "", "", "", "", err
	}

	if role == "" {
		if storedRole, roleOK, roleErr := st.GetMeta(ctx, "node_role"); roleErr == nil && roleOK && strings.TrimSpace(storedRole) != "" {
			role = config.NodeRole(strings.TrimSpace(storedRole))
		} else {
			role = config.RoleResolver
		}
	}
	if err := st.SetMeta(ctx, "node_role", string(role)); err != nil {
		return nil, "", "", "", "", "", err
	}

	bundle, err = pki.LoadBundle(pkiDir)
	if err != nil {
		return nil, "", "", "", "", "", fmt.Errorf("load PKI bundle: %w", err)
	}
	return bundle, nodeID, clusterID, jwtSecret, nodeName, role, nil
}

func resolveAndPersistAdvertiseAddr(ctx context.Context, st *store.Store, cfgAdv, boundAddr string) (string, error) {
	managedRaw, managedOK, _ := st.GetMeta(ctx, "node_config_managed")
	configManaged := managedOK && strings.TrimSpace(managedRaw) == "1"

	var adv string
	if configManaged {
		if stored, ok, err := st.GetMeta(ctx, "advertise_addr"); err == nil && ok && strings.TrimSpace(stored) != "" {
			adv = strings.TrimSpace(stored)
		}
	}
	if adv == "" {
		adv = strings.TrimSpace(cfgAdv)
	}
	if adv == "" {
		if stored, ok, err := st.GetMeta(ctx, "advertise_addr"); err == nil && ok && strings.TrimSpace(stored) != "" {
			adv = strings.TrimSpace(stored)
		}
	}
	if adv == "" {
		adv = normalizeBoundAddr(boundAddr)
	}
	if err := st.SetMeta(ctx, "advertise_addr", adv); err != nil {
		return "", err
	}
	return adv, nil
}

func normalizeBoundAddr(boundAddr string) string {
	host, port, err := net.SplitHostPort(boundAddr)
	if err != nil {
		return boundAddr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return boundAddr
}

// errNodeRemoved is returned at startup when this node's own roster entry is a tombstone.
var errNodeRemoved = errors.New("this node was removed from the cluster; join again with a fresh data directory")

func upsertSelfPeer(ctx context.Context, st *store.Store, nodeID, nodeName, advertiseAddr string, role config.NodeRole) error {
	now := time.Now().UTC().Unix()
	var appliedVer int64
	if raw, ok, err := st.GetMeta(ctx, "applied_policy_version"); err == nil && ok && strings.TrimSpace(raw) != "" {
		if parsed, parseErr := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); parseErr == nil {
			appliedVer = parsed
		}
	}
	targetVer, err := st.MaxTargetPolicyVersion(ctx)
	if err != nil {
		return err
	}

	existing, err := st.GetPeer(ctx, nodeID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}

	if err == nil && existing.Deleted {
		// An admin removed this node. Re-registering would clear the tombstone with a newer
		// Lamport value and undo the removal, so a removed node must join again from scratch.
		return errNodeRemoved
	}

	if errors.Is(err, store.ErrNotFound) {
		lamport, err := st.NextLamport(ctx)
		if err != nil {
			return err
		}
		return st.UpsertPeer(ctx, store.Peer{
			NodeID:               nodeID,
			Name:                 nodeName,
			AdvertiseAddr:        advertiseAddr,
			Role:                 string(role),
			Status:               "online",
			LastSeenAt:           now,
			AppliedPolicyVersion: appliedVer,
			TargetPolicyVersion:  targetVer,
			UpdatedLamport:       lamport,
			UpdatedBy:            nodeID,
			Deleted:              false,
		})
	}

	lamport := existing.UpdatedLamport
	updatedBy := existing.UpdatedBy
	if existing.Name != nodeName || existing.AdvertiseAddr != advertiseAddr || existing.Role != string(role) || existing.Deleted {
		next, err := st.NextLamport(ctx)
		if err != nil {
			return err
		}
		lamport = next
		updatedBy = nodeID
	}

	existing.Name = nodeName
	existing.AdvertiseAddr = advertiseAddr
	existing.Role = string(role)
	existing.Status = "online"
	existing.LastSeenAt = now
	existing.AppliedPolicyVersion = appliedVer
	existing.TargetPolicyVersion = targetVer
	existing.UpdatedLamport = lamport
	existing.UpdatedBy = updatedBy
	existing.Deleted = false
	return st.UpsertPeer(ctx, existing)
}

func defaultNodeName() string {
	h, err := os.Hostname()
	if err != nil || strings.TrimSpace(h) == "" {
		return "deka-node"
	}
	return strings.TrimSpace(h)
}

func listenEphemeral() (net.Listener, error) {
	return net.Listen("tcp", "127.0.0.1:0")
}

func generateRandomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

const (
	controlPlaneReadHeaderTimeout = 10 * time.Second
	controlPlaneIdleTimeout       = 120 * time.Second
	controlPlaneMaxHeaderBytes    = 64 << 10
)

// newControlPlaneHTTPServer builds the public :8443 server with Slowloris protections.
// WriteTimeout and ReadTimeout are intentionally left unset: telemetry exports and
// WebSocket streams are long-lived and enforce their own per-write deadlines.
func newControlPlaneHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: controlPlaneReadHeaderTimeout,
		IdleTimeout:       controlPlaneIdleTimeout,
		MaxHeaderBytes:    controlPlaneMaxHeaderBytes,
	}
}
