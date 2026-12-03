package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"

	"github.com/crossdesk-fnconnect/fn-connect-lab/pkg/fnauth"
	"github.com/crossdesk-fnconnect/fn-connect-lab/pkg/protocol"
)

const (
	defaultPrefix        = "/app/fnconnectlab"
	healthyReconnectSpan = 15 * time.Second
	maxReconnectBackoff  = 30 * time.Second
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "login":
		err = cmdLogin(args)
	case "auth-check":
		err = cmdAuthCheck(args)
	case "auth-watch":
		err = cmdAuthWatch(args)
	case "probe":
		err = cmdProbe(args)
	case "ws-echo":
		err = cmdWSEcho(args)
	case "stream":
		err = cmdStream(args)
	case "relay-pair":
		err = cmdRelayPair(args)
	case "suite":
		err = cmdSuite(args)
	case "logout":
		err = cmdLogout(args)
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "未知子命令: %s\n\n", sub)
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %s\n", fnauth.RedactSensitive(err.Error()))
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`FN Connect Lab 跨平台测试客户端 (CrossDesk × FN Connect 第三阶段验证工具)

用法:
  fn-connect-lab-client <command> [flags]

子命令:
  login        绑定 FN ID 并通过飞牛 NAS 本地账号完成登录（支持访问码与 TOTP 2FA，不保存明文密码）
  auth-check   验证已保存凭据状态；若 fnos-token 过期则自动测试 longToken 无密恢复
  auth-watch   长时无人值守会话监测（定期探测登录态与常驻 WS，验证过期/恢复行为并导出日志）
  probe        执行 FN ID 发现 + HTTPS API Echo 连通性与延迟测试
  ws-echo      WebSocket 二进制 Echo 延迟与抖动测试（Min/Avg/P50/P95/P99/Jitter）
  stream       单向/双向持续二进制流测试（支持模拟视频关键帧、满负载 RTT、断线自动重连）
  relay-pair   双客户端经 NAS 配对转发测试（场景 C 双外网 / 场景 D 局域网+外网）
  suite        一键运行多码率基准测试套件（1/2/4/6/8/10 Mbps）并导出 JSON + Markdown 报告
  logout       清除本地加密保存的会话凭据

示例:
  fn-connect-lab-client login --fnid mynas --lan http://192.168.31.50:8000 --user admin
  fn-connect-lab-client suite --mode fn-connect --rates 1,2,4,6,8,10 --duration 15 --out report.json`)
}

func getStore(dirFlag string) (*fnauth.EncryptedSessionStore, error) {
	if dirFlag == "" {
		var err error
		dirFlag, err = fnauth.DefaultStoreDir()
		if err != nil {
			return nil, err
		}
	}
	return &fnauth.EncryptedSessionStore{Dir: dirFlag}, nil
}

func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	fnIDRaw := fs.String("fnid", "", "飞牛 FN ID（例如 mynas 或 https://mynas.fnos.net）")
	baseURLFlag := fs.String("base-url", "", "可选：直接指定网关基础 URL（用于测试或局域网 HTTPS/HTTP）")
	lanURL := fs.String("lan", "", "可选：NAS 局域网 Web 地址（例如 http://192.168.31.50:8000）")
	lanTCPURL := fs.String("lan-tcp", "", "可选：FN Connect Lab 局域网直连 TCP 地址（例如 http://192.168.31.50:19876）")
	lanTCPToken := fs.String("lan-token", "", "可选：局域网直连 TCP Bearer 令牌")
	user := fs.String("user", "", "NAS 本地账号用户名")
	password := fs.String("password", "", "NAS 本地账号密码（留空则交互提示，绝不落盘）")
	accessCode := fs.String("access-code", "", "可选：设备访问码（若 NAS 启用访问码）")
	trust2FA := fs.Bool("trust-2fa", true, "2FA 验证时勾选信任本设备")
	storeDir := fs.String("state-dir", "", "会话加密存储目录")
	_ = fs.Parse(args)

	if *fnIDRaw == "" && *baseURLFlag == "" {
		if *lanTCPURL != "" && *lanTCPToken != "" {
			store, err := getStore(*storeDir)
			if err != nil {
				return err
			}
			sess := &fnauth.Session{
				LANURL:      strings.TrimRight(*lanURL, "/"),
				LANTCPURL:   strings.TrimRight(*lanTCPURL, "/"),
				LANTCPToken: strings.TrimSpace(*lanTCPToken),
				UpdatedAt:   time.Now().UTC(),
			}
			if err := store.Save(sess); err != nil {
				return err
			}
			fmt.Printf("已保存纯局域网测试配置（无需 FN Connect 登录）至 %s\n", store.Dir)
			return nil
		}
		return errors.New("必须提供 --fnid / --base-url，或纯局域网模式提供 --lan-tcp 与 --lan-token")
	}
	if *user == "" {
		return errors.New("必须提供 --user（NAS 本地账号，非飞牛云手机号）")
	}

	var fnID string
	baseURL := strings.TrimRight(*baseURLFlag, "/")
	useRelay := false
	httpClient := newHTTPClient()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	if *fnIDRaw != "" {
		var err error
		fnID, err = fnauth.NormalizeFNID(*fnIDRaw)
		if err != nil {
			return err
		}
		useRelay = true
		if baseURL == "" {
			fmt.Printf("[1/4] 正在查询 FN ID 发现服务 (%s)...\n", fnID)
			disc, err := fnauth.Discover(ctx, httpClient, "", fnID)
			if err != nil {
				fmt.Printf("      发现接口不可用 (%v)，回退默认地址 https://%s.fnos.net\n", err, fnID)
				baseURL = "https://" + fnID + ".fnos.net"
			} else {
				baseURL = disc.RelayBaseURL()
				fmt.Printf("      发现成功: relay=%s, lan=%v, ipv6=%v, httpPort=%d, httpsPort=%d\n",
					baseURL, disc.IPv4, disc.PublicIPv6, disc.HTTPPort, disc.HTTPSPort)
			}
		}
	}

	// Step 2: Detect / verify Access Code (fnOS >= 1.2.0203)
	var accessCodeSess string
	fmt.Printf("[2/4] 检测访问码门禁 (%s)...\n", baseURL)
	needAC, err := fnauth.DetectAccessCode(ctx, httpClient, baseURL, defaultPrefix+"/api/health", "")
	if err != nil {
		fmt.Printf("      门禁探测警告: %v（继续尝试登录）\n", err)
	} else if needAC {
		fmt.Println("      检测到 NAS 已启用访问码保护")
		code := *accessCode
		if code == "" {
			code = promptLine("请输入 NAS 访问码: ")
		}
		accessCodeSess, err = fnauth.VerifyAccessCode(ctx, httpClient, baseURL, code)
		if err != nil {
			return err
		}
		fmt.Println("      访问码验证通过")
	} else {
		fmt.Println("      未触发访问码拦截")
	}

	pass := *password
	if pass == "" {
		pass = promptLine("请输入 NAS 本地账号密码（仅本次内存使用，不保存明文）: ")
	}

	fmt.Printf("[3/4] 正在通过 /websocket?type=main 执行加密登录 (user=%s)...\n", *user)
	sc := &fnauth.SessionClient{HTTPClient: httpClient}
	sess, err := sc.WebLogin(ctx, fnauth.LoginOptions{
		BaseURL:        baseURL,
		FNID:           fnID,
		Username:       *user,
		Password:       pass,
		AccessCodeSess: accessCodeSess,
		UseRelayCookie: useRelay,
		TrustDevice2FA: *trust2FA,
		TwoFactorPrompt: func(secureEmail string) (string, error) {
			fmt.Printf("检测到 2FA 双重验证 (安全邮箱提示: %s)\n", secureEmail)
			return promptLine("请输入 6 位动态验证码 (TOTP): "), nil
		},
	})
	if err != nil {
		return err
	}
	sess.LANURL = strings.TrimRight(*lanURL, "/")
	sess.LANTCPURL = strings.TrimRight(*lanTCPURL, "/")
	sess.LANTCPToken = strings.TrimSpace(*lanTCPToken)

	store, err := getStore(*storeDir)
	if err != nil {
		return err
	}
	if err := store.Save(sess); err != nil {
		return err
	}
	fmt.Printf("[4/4] 登录成功！已加密保存会话（无明文密码）至 %s\n", store.Dir)
	fmt.Printf("      UID=%s, Admin=%v, hasLongToken=%v, hasSecret=%v\n",
		sess.UID, sess.IsAdmin, sess.LongToken != "", sess.Secret != "")

	// Immediate verification against FN Connect Lab /api/health
	health, err := fetchHealthWithAutoRecover(ctx, httpClient, store, sess, useRelay, false)
	if err != nil {
		fmt.Printf("      提示：登录已保存，但访问 FN Connect Lab 服务端返回：%v（请确认 NAS 上已安装并启动 FN Connect Lab FPK）\n", err)
		return nil
	}
	fmt.Printf("      FN Connect Lab 连通验证通过！auth_mode=%s, user=%s, server_fnid=%s\n",
		health.AuthMode, health.Username, health.FNID)
	return nil
}

func cmdLogout(args []string) error {
	fs := flag.NewFlagSet("logout", flag.ExitOnError)
	storeDir := fs.String("state-dir", "", "会话加密存储目录")
	_ = fs.Parse(args)
	store, err := getStore(*storeDir)
	if err != nil {
		return err
	}
	if err := store.Clear(); err != nil {
		return err
	}
	fmt.Println("已安全清除本地加密会话。")
	return nil
}

func cmdAuthCheck(args []string) error {
	fs := flag.NewFlagSet("auth-check", flag.ExitOnError)
	mode := fs.String("mode", "fn-connect", "测试通道: fn-connect | lan | lan-tcp")
	forceRecover := fs.Bool("force-recover", false, "强制跳过现有 fnos-token，测试 longToken 无密刷新")
	storeDir := fs.String("state-dir", "", "会话加密存储目录")
	_ = fs.Parse(args)

	store, sess, err := loadSession(*storeDir)
	if err != nil {
		return err
	}
	httpClient := newHTTPClient()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if *forceRecover {
		fmt.Println("正在强制执行 longToken 无密会话恢复测试...")
		sc := &fnauth.SessionClient{HTTPClient: httpClient}
		t0 := time.Now()
		recovered, err := sc.Recover(ctx, sess, *mode == "fn-connect", true)
		if err != nil {
			return fmt.Errorf("longToken 恢复失败: %w", err)
		}
		if err := store.Save(recovered); err != nil {
			return err
		}
		sess = recovered
		fmt.Printf("longToken 恢复成功！耗时 %.1f ms\n", float64(time.Since(t0).Microseconds())/1000.0)
	}

	targetBase, useRelay, bearer, err := resolveTarget(sess, *mode)
	if err != nil {
		return err
	}
	health, err := fetchHealthOnTarget(ctx, httpClient, store, sess, targetBase, useRelay, bearer)
	if err != nil {
		return err
	}
	out, _ := json.MarshalIndent(health, "", "  ")
	fmt.Println(string(out))
	return nil
}

func cmdAuthWatch(args []string) error {
	fs := flag.NewFlagSet("auth-watch", flag.ExitOnError)
	mode := fs.String("mode", "fn-connect", "测试通道: fn-connect | lan")
	intervalSec := fs.Int("interval", 300, "巡检周期（秒），默认 300s (5 分钟)")
	durationMin := fs.Int("duration-min", 60, "持续观察时长（分钟），0 表示持续运行直到 Ctrl+C")
	holdWS := fs.Bool("hold-ws", true, "同时保持一条常驻 WebSocket，验证会话过期时现有 WS 是否被主动切断")
	keepaliveMain := fs.Bool("keepalive-main", false, "同时维持 /websocket?type=main JSON ping+user.active 心跳，对比是否延长会话寿命")
	outFile := fs.String("out", "", "导出巡检日志 JSON 文件路径")
	storeDir := fs.String("state-dir", "", "会话加密存储目录")
	_ = fs.Parse(args)

	store, sess, err := loadSession(*storeDir)
	if err != nil {
		return err
	}
	targetBase, useRelay, bearer, err := resolveTarget(sess, *mode)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if *durationMin > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(*durationMin)*time.Minute)
		defer cancel()
	}

	type watchEvent struct {
		Time        time.Time `json:"time"`
		Kind        string    `json:"kind"`
		OK          bool      `json:"ok"`
		Recovered   bool      `json:"recovered,omitempty"`
		LatencyMs   float64   `json:"latency_ms,omitempty"`
		Detail      string    `json:"detail"`
	}

	var mu sync.Mutex
	var events []watchEvent
	record := func(kind string, ok, recovered bool, latMs float64, detail string) {
		ev := watchEvent{
			Time:      time.Now().UTC(),
			Kind:      kind,
			OK:        ok,
			Recovered: recovered,
			LatencyMs: latMs,
			Detail:    fnauth.RedactSensitive(detail),
		}
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
		fmt.Printf("[%s] %-14s ok=%-5v rec=%-5v %.1fms %s\n",
			ev.Time.Format("15:04:05"), kind, ok, recovered, latMs, ev.Detail)
	}

	httpClient := newHTTPClient()

	// Optional main WS keepalive loop
	if *keepaliveMain {
		go func() {
			sc := &fnauth.SessionClient{HTTPClient: httpClient}
			for ctx.Err() == nil {
				err := sc.KeepaliveLoop(ctx, sess, useRelay, 15*time.Second, 60*time.Second)
				if ctx.Err() != nil {
					return
				}
				record("main_keepalive", false, false, 0, fmt.Sprintf("dropped: %v", err))
				select {
				case <-ctx.Done():
					return
				case <-time.After(10 * time.Second):
				}
			}
		}()
	}

	// Optional persistent app WebSocket to observe if session expiry actively kills open WS
	if *holdWS {
		go func() {
			backoff := time.Second
			for ctx.Err() == nil {
				mu.Lock()
				curSess := *sess
				mu.Unlock()
				conn, err := dialLabWS(ctx, httpClient, targetBase+defaultPrefix+"/ws/echo", &curSess, useRelay, bearer)
				if err != nil {
					record("hold_ws_dial", false, false, 0, err.Error())
					sleepWithJitter(ctx, backoff)
					backoff = minDur(backoff*2, maxReconnectBackoff)
					continue
				}
				openedAt := time.Now()
				record("hold_ws_open", true, false, 0, "persistent WS connected")
				// Ping every 30s
				ticker := time.NewTicker(30 * time.Second)
				var seq uint64
				for {
					select {
					case <-ctx.Done():
						ticker.Stop()
						conn.Close(websocket.StatusNormalClosure, "watch done")
						return
					case <-ticker.C:
						seq++
						t0 := time.Now()
						frame := protocol.EncodeFrame(nil, protocol.FrameHeader{
							Kind:       protocol.FrameKindProbeReq,
							Seq:        seq,
							SendTimeNs: t0.UnixNano(),
						}, []byte("hold"))
						wCtx, c := context.WithTimeout(ctx, 10*time.Second)
						err := conn.Write(wCtx, websocket.MessageBinary, frame)
						if err == nil {
							_, _, err = conn.Read(wCtx)
						}
						c()
						if err != nil {
							ticker.Stop()
							conn.Close(websocket.StatusGoingAway, "read/write err")
							record("hold_ws_drop", false, false, 0, fmt.Sprintf("alive=%.1fs err=%v", time.Since(openedAt).Seconds(), err))
							if time.Since(openedAt) >= healthyReconnectSpan {
								backoff = time.Second
							} else {
								backoff = minDur(backoff*2, maxReconnectBackoff)
							}
							goto reconnectHold
						}
						record("hold_ws_ping", true, false, float64(time.Since(t0).Microseconds())/1000.0, fmt.Sprintf("seq=%d alive=%.0fs", seq, time.Since(openedAt).Seconds()))
					}
				}
			reconnectHold:
				sleepWithJitter(ctx, backoff)
			}
		}()
	}

	// Periodic HTTP auth probe + auto recovery
	probeOnce := func() {
		t0 := time.Now()
		mu.Lock()
		curSess := *sess
		mu.Unlock()
		h, err := fetchHealthRaw(ctx, httpClient, targetBase, &curSess, useRelay, bearer)
		if err == nil {
			record("http_probe", true, false, float64(time.Since(t0).Microseconds())/1000.0,
				fmt.Sprintf("uid=%s active_ws=%d", h.UserID, h.ActiveWS))
			return
		}
		var ae *fnauth.AuthError
		if errors.As(err, &ae) && ae.Code == fnauth.ErrCodeSessionExpired && bearer == "" {
			recStart := time.Now()
			sc := &fnauth.SessionClient{HTTPClient: httpClient}
			rec, rErr := sc.Recover(ctx, &curSess, useRelay, true)
			if rErr != nil {
				record("session_recover", false, false, float64(time.Since(recStart).Microseconds())/1000.0, rErr.Error())
				return
			}
			_ = store.Save(rec)
			mu.Lock()
			*sess = *rec
			mu.Unlock()
			record("session_recover", true, true, float64(time.Since(recStart).Microseconds())/1000.0, "recovered fnos-token via longToken")
			return
		}
		record("http_probe", false, false, float64(time.Since(t0).Microseconds())/1000.0, err.Error())
	}

	probeOnce()
	ticker := time.NewTicker(time.Duration(*intervalSec) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			if *outFile != "" {
				mu.Lock()
				raw, _ := json.MarshalIndent(events, "", "  ")
				mu.Unlock()
				_ = os.WriteFile(*outFile, raw, 0o644)
				fmt.Printf("已导出巡检记录至 %s（共 %d 条）\n", *outFile, len(events))
			}
			return nil
		case <-ticker.C:
			probeOnce()
		}
	}
}

func cmdProbe(args []string) error {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	mode := fs.String("mode", "fn-connect", "测试通道: fn-connect | lan | lan-tcp")
	count := fs.Int("count", 10, "HTTPS Echo 次数")
	storeDir := fs.String("state-dir", "", "会话加密存储目录")
	_ = fs.Parse(args)

	store, sess, err := loadSession(*storeDir)
	if err != nil {
		return err
	}
	targetBase, useRelay, bearer, err := resolveTarget(sess, *mode)
	if err != nil {
		return err
	}
	httpClient := newHTTPClient()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if sess.FNID != "" {
		if disc, err := fnauth.Discover(ctx, httpClient, "", sess.FNID); err == nil {
			fmt.Printf("FN ID Discovery: relay=%s, lan=%v, public_ipv6=%v, http=%d, https=%d\n",
				disc.RelayBaseURL(), disc.IPv4, disc.PublicIPv6, disc.HTTPPort, disc.HTTPSPort)
		}
	}
	health, err := fetchHealthOnTarget(ctx, httpClient, store, sess, targetBase, useRelay, bearer)
	if err != nil {
		return err
	}
	lat, err := runHTTPSEcho(ctx, httpClient, targetBase, sess, useRelay, bearer, *count, 1024)
	if err != nil {
		return err
	}
	res := map[string]any{
		"mode":       *mode,
		"target":     targetBase,
		"health":     health,
		"https_echo": lat,
	}
	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))
	return nil
}

func cmdWSEcho(args []string) error {
	fs := flag.NewFlagSet("ws-echo", flag.ExitOnError)
	mode := fs.String("mode", "fn-connect", "测试通道: fn-connect | lan | lan-tcp")
	count := fs.Int("count", 50, "探测包数量")
	size := fs.Int("size", 1024, "单包负载字节数")
	storeDir := fs.String("state-dir", "", "会话加密存储目录")
	_ = fs.Parse(args)

	store, sess, err := loadSession(*storeDir)
	if err != nil {
		return err
	}
	targetBase, useRelay, bearer, err := resolveTarget(sess, *mode)
	if err != nil {
		return err
	}
	httpClient := newHTTPClient()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	if _, err := fetchHealthOnTarget(ctx, httpClient, store, sess, targetBase, useRelay, bearer); err != nil {
		return err
	}
	lat, err := runWSEcho(ctx, httpClient, targetBase, sess, useRelay, bearer, *count, *size)
	if err != nil {
		return err
	}
	out, _ := json.MarshalIndent(map[string]any{
		"mode":          *mode,
		"target":        targetBase,
		"payload_bytes": *size,
		"ws_echo":       lat,
	}, "", "  ")
	fmt.Println(string(out))
	return nil
}

func cmdStream(args []string) error {
	fs := flag.NewFlagSet("stream", flag.ExitOnError)
	mode := fs.String("mode", "fn-connect", "测试通道: fn-connect | lan | lan-tcp")
	dir := fs.String("dir", "bi", "流方向: up | down | bi")
	mbps := fs.Float64("mbps", 4.0, "目标持续码率 (Mbps)")
	durationSec := fs.Int("duration", 15, "持续时长（秒）")
	frameBytes := fs.Int("frame-bytes", 1200, "单帧负载字节数")
	simVideo := fs.Bool("video", false, "模拟视频流（周期关键帧突发 + P帧）")
	fps := fs.Int("fps", 30, "模拟视频帧率")
	outFile := fs.String("out", "", "可选：结果 JSON 输出文件")
	storeDir := fs.String("state-dir", "", "会话加密存储目录")
	_ = fs.Parse(args)

	store, sess, err := loadSession(*storeDir)
	if err != nil {
		return err
	}
	targetBase, useRelay, bearer, err := resolveTarget(sess, *mode)
	if err != nil {
		return err
	}
	httpClient := newHTTPClient()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if _, err := fetchHealthOnTarget(ctx, httpClient, store, sess, targetBase, useRelay, bearer); err != nil {
		return err
	}

	res, err := runStreamBenchmark(ctx, httpClient, store, sess, targetBase, *mode, useRelay, bearer, protocol.StreamConfig{
		Direction:     *dir,
		TargetMbps:    *mbps,
		DurationSec:   *durationSec,
		FrameBytes:    *frameBytes,
		SimulateVideo: *simVideo,
		FPS:           *fps,
	})
	if err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(raw))
	if *outFile != "" {
		if err := os.WriteFile(*outFile, raw, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func cmdRelayPair(args []string) error {
	fs := flag.NewFlagSet("relay-pair", flag.ExitOnError)
	mode := fs.String("mode", "fn-connect", "测试通道: fn-connect | lan | lan-tcp")
	createRoom := fs.Bool("create-room", false, "自动创建新房间并打印房间 ID/令牌")
	dropOldest := fs.Bool("drop-oldest", true, "房间满队列时丢弃旧帧（模拟实时视频）")
	roomID := fs.String("room", "", "已有房间 ID")
	roomToken := fs.String("token", "", "已有房间令牌")
	role := fs.String("role", "a", "角色: a (主动发流+RTT探测) | b (接收+回声RTT探测)")
	mbps := fs.Float64("mbps", 4.0, "role=a 时的发送目标码率 (Mbps)")
	durationSec := fs.Int("duration", 30, "持续时长（秒）")
	frameBytes := fs.Int("frame-bytes", 1200, "单帧负载字节数")
	outFile := fs.String("out", "", "可选：结果 JSON 输出文件")
	storeDir := fs.String("state-dir", "", "会话加密存储目录")
	_ = fs.Parse(args)

	store, sess, err := loadSession(*storeDir)
	if err != nil {
		return err
	}
	targetBase, useRelay, bearer, err := resolveTarget(sess, *mode)
	if err != nil {
		return err
	}
	httpClient := newHTTPClient()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if _, err := fetchHealthOnTarget(ctx, httpClient, store, sess, targetBase, useRelay, bearer); err != nil {
		return err
	}

	rid := *roomID
	rtok := *roomToken
	if *createRoom {
		rm, err := createRelayRoom(ctx, httpClient, targetBase, sess, useRelay, bearer, *dropOldest)
		if err != nil {
			return err
		}
		rid = rm.ID
		rtok = rm.Token
		fmt.Printf("已创建配对房间: room=%s token=%s\n", rid, rtok)
		fmt.Printf("请在另一台客户端运行:\n  fn-connect-lab-client relay-pair --mode fn-connect --room %s --token %s --role b --duration %d\n\n",
			rid, rtok, *durationSec+15)
	}
	if rid == "" || rtok == "" {
		return errors.New("请指定 --room 与 --token，或使用 --create-room")
	}

	wsEndpoint := fmt.Sprintf("%s%s/ws/relay?room=%s&token=%s&role=%s",
		targetBase, defaultPrefix, url.QueryEscape(rid), url.QueryEscape(rtok), url.QueryEscape(*role))

	conn, err := dialLabWS(ctx, httpClient, wsEndpoint, sess, useRelay, bearer)
	if err != nil {
		return err
	}
	defer conn.Close(websocket.StatusNormalClosure, "relay done")

	startedAt := time.Now()
	endAt := startedAt.Add(time.Duration(*durationSec) * time.Second)
	runCtx, cancel := context.WithDeadline(ctx, endAt)
	defer cancel()

	var bytesSent, bytesRecv, framesSent, framesRecv atomic.Int64
	var rttMu sync.Mutex
	var rtts []float64
	pending := make(map[uint64]time.Time)
	var writeMu sync.Mutex

	writeBin := func(data []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		wCtx, c := context.WithTimeout(runCtx, 10*time.Second)
		defer c()
		if err := conn.Write(wCtx, websocket.MessageBinary, data); err != nil {
			return err
		}
		bytesSent.Add(int64(len(data)))
		framesSent.Add(1)
		return nil
	}

	var wg sync.WaitGroup
	if *role == "a" {
		// Role A: Paced binary stream + periodic RTT probes every 250ms
		wg.Add(1)
		go func() {
			defer wg.Done()
			payload := make([]byte, *frameBytes)
			bytesPerSec := (*mbps * 1_000_000.0) / 8.0
			var seq uint64
			var buf []byte
			t0 := time.Now()
			for runCtx.Err() == nil {
				seq++
				buf = protocol.EncodeFrame(buf, protocol.FrameHeader{
					Kind:       protocol.FrameKindData,
					Flags:      protocol.FlagDropEligible,
					Seq:        seq,
					SendTimeNs: time.Now().UnixNano(),
				}, payload)
				if err := writeBin(buf); err != nil {
					return
				}
				expected := time.Duration(float64(bytesSent.Load()) / bytesPerSec * float64(time.Second))
				if wait := expected - time.Since(t0); wait > time.Millisecond {
					timer := time.NewTimer(wait)
					select {
					case <-runCtx.Done():
						timer.Stop()
						return
					case <-timer.C:
					}
				}
			}
		}()

		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(250 * time.Millisecond)
			defer ticker.Stop()
			var pSeq uint64
			for {
				select {
				case <-runCtx.Done():
					return
				case <-ticker.C:
					pSeq++
					now := time.Now()
					rttMu.Lock()
					pending[pSeq] = now
					rttMu.Unlock()
					frame := protocol.EncodeFrame(nil, protocol.FrameHeader{
						Kind:       protocol.FrameKindProbeReq,
						Seq:        pSeq,
						SendTimeNs: now.UnixNano(),
					}, make([]byte, 32))
					_ = writeBin(frame)
				}
			}
		}()
	}

	// Reader loop for both roles
	for runCtx.Err() == nil {
		typ, data, err := conn.Read(runCtx)
		if err != nil {
			break
		}
		if typ != websocket.MessageBinary {
			continue
		}
		bytesRecv.Add(int64(len(data)))
		framesRecv.Add(1)
		if h, payload, err := protocol.DecodeFrame(data); err == nil {
			if *role == "b" && h.Kind == protocol.FrameKindProbeReq {
				h.Kind = protocol.FrameKindProbeResp
				h.EchoTimeNs = time.Now().UnixNano()
				resp := protocol.EncodeFrame(nil, h, payload)
				_ = writeBin(resp)
			} else if *role == "a" && h.Kind == protocol.FrameKindProbeResp {
				rttMu.Lock()
				if sentAt, ok := pending[h.Seq]; ok {
					rtts = append(rtts, float64(time.Since(sentAt).Microseconds())/1000.0)
					delete(pending, h.Seq)
				}
				rttMu.Unlock()
			}
		}
	}
	wg.Wait()

	dur := time.Since(startedAt).Seconds()
	if dur <= 0 {
		dur = 0.001
	}
	res := protocol.StreamResult{
		Scenario:         fmt.Sprintf("relay-pair-%s", *role),
		Endpoint:         targetBase,
		TransportMode:    *mode,
		Direction:        fmt.Sprintf("role-%s", *role),
		TargetMbps:       *mbps,
		DurationSec:      dur,
		BytesSent:        bytesSent.Load(),
		BytesReceived:    bytesRecv.Load(),
		FramesSent:       framesSent.Load(),
		FramesReceived:   framesRecv.Load(),
		TxMbps:           round3((float64(bytesSent.Load()) * 8.0) / (dur * 1_000_000.0)),
		RxMbps:           round3((float64(bytesRecv.Load()) * 8.0) / (dur * 1_000_000.0)),
		EstimatedTotalMB: round3(float64(bytesSent.Load()+bytesRecv.Load()) / (1024 * 1024)),
		Latency:          protocol.SummarizeLatencies(rtts),
		StartedAt:        startedAt.UTC(),
		FinishedAt:       time.Now().UTC(),
		Notes:            "Estimated client-side transfer bytes; actual FN Connect billing quota should be compared in Feiniu Member Center.",
	}
	raw, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(raw))
	if *outFile != "" {
		_ = os.WriteFile(*outFile, raw, 0o644)
	}
	return nil
}

func cmdSuite(args []string) error {
	fs := flag.NewFlagSet("suite", flag.ExitOnError)
	mode := fs.String("mode", "fn-connect", "测试通道: fn-connect | lan | lan-tcp")
	scenario := fs.String("scenario", "B-single-wan", "测试场景标识（如 A-lan / B-single-wan / D-lan-wan）")
	ratesCSV := fs.String("rates", "1,2,4,6,8,10", "码率阶梯列表 (Mbps，逗号分隔)")
	dir := fs.String("dir", "bi", "推流方向: up | down | bi")
	durationSec := fs.Int("duration", 15, "每档码率测试时长（秒）")
	outFile := fs.String("out", "fn-connect-suite-report.json", "导出 JSON 报告路径")
	storeDir := fs.String("state-dir", "", "会话加密存储目录")
	_ = fs.Parse(args)

	store, sess, err := loadSession(*storeDir)
	if err != nil {
		return err
	}
	targetBase, useRelay, bearer, err := resolveTarget(sess, *mode)
	if err != nil {
		return err
	}
	httpClient := newHTTPClient()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	fmt.Printf("=== FN Connect Lab 基准测试套件 [%s | mode=%s | target=%s] ===\n", *scenario, *mode, targetBase)
	healthBefore, err := fetchHealthOnTarget(ctx, httpClient, store, sess, targetBase, useRelay, bearer)
	if err != nil {
		return err
	}
	fmt.Printf("[1/3] HTTPS API Echo (10次)...\n")
	httpsLat, err := runHTTPSEcho(ctx, httpClient, targetBase, sess, useRelay, bearer, 10, 1024)
	if err != nil {
		return err
	}
	fmt.Printf("      HTTPS Avg=%.2fms P95=%.2fms P99=%.2fms\n", httpsLat.AvgMs, httpsLat.P95Ms, httpsLat.P99Ms)

	fmt.Printf("[2/3] WebSocket Binary Echo (50次)...\n")
	wsLat, err := runWSEcho(ctx, httpClient, targetBase, sess, useRelay, bearer, 50, 1024)
	if err != nil {
		return err
	}
	fmt.Printf("      WS Echo Avg=%.2fms P95=%.2fms P99=%.2fms Jitter=%.2fms\n",
		wsLat.AvgMs, wsLat.P95Ms, wsLat.P99Ms, wsLat.JitterMs)

	fmt.Printf("[3/3] 码率阶梯压力测试 (rates=%s Mbps, dir=%s, each=%ds)...\n", *ratesCSV, *dir, *durationSec)
	var runs []protocol.StreamResult
	for _, part := range strings.Split(*ratesCSV, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		rate, err := strconv.ParseFloat(part, 64)
		if err != nil || rate <= 0 {
			continue
		}
		fmt.Printf("  -> 运行 %.1f Mbps (%s, %ds)... ", rate, *dir, *durationSec)
		r, err := runStreamBenchmark(ctx, httpClient, store, sess, targetBase, *mode, useRelay, bearer, protocol.StreamConfig{
			Direction:     *dir,
			TargetMbps:    rate,
			DurationSec:   *durationSec,
			FrameBytes:    1200,
			SimulateVideo: true,
			FPS:           30,
		})
		if err != nil {
			fmt.Printf("FAILED: %v\n", err)
			continue
		}
		r.Scenario = *scenario
		runs = append(runs, *r)
		fmt.Printf("Tx=%.2f Mbps, Rx=%.2f Mbps, FullLoadRTT Avg=%.2f/P95=%.2f/P99=%.2fms, Jitter=%.2fms, Disc=%d\n",
			r.TxMbps, r.RxMbps, r.Latency.AvgMs, r.Latency.P95Ms, r.Latency.P99Ms, r.Latency.JitterMs, r.Disconnects)
	}

	healthAfter, _ := fetchHealthOnTarget(ctx, httpClient, store, sess, targetBase, useRelay, bearer)
	report := map[string]any{
		"generated_at":  time.Now().UTC(),
		"scenario":      *scenario,
		"mode":          *mode,
		"target":        targetBase,
		"health_before": healthBefore,
		"health_after":  healthAfter,
		"https_echo":    httpsLat,
		"ws_echo":       wsLat,
		"stream_runs":   runs,
	}
	raw, _ := json.MarshalIndent(report, "", "  ")
	if err := os.WriteFile(*outFile, raw, 0o644); err != nil {
		return err
	}
	fmt.Printf("\n测试套件完成！已导出报告至 %s\n", *outFile)
	return nil
}

// --- Helper implementations ---

func loadSession(dirFlag string) (*fnauth.EncryptedSessionStore, *fnauth.Session, error) {
	store, err := getStore(dirFlag)
	if err != nil {
		return nil, nil, err
	}
	sess, err := store.Load()
	if err != nil {
		return nil, nil, fmt.Errorf("未找到已保存会话，请先运行 `fn-connect-lab-client login`: %w", err)
	}
	return store, sess, nil
}

func resolveTarget(sess *fnauth.Session, mode string) (baseURL string, useRelay bool, bearer string, err error) {
	switch mode {
	case "fn-connect":
		if sess.BaseURL == "" {
			return "", false, "", errors.New("会话中未配置 FN Connect BaseURL")
		}
		return sess.BaseURL, true, "", nil
	case "lan":
		if sess.LANURL == "" {
			return "", false, "", errors.New("会话中未配置 --lan（NAS 局域网 Web 地址）")
		}
		return sess.LANURL, false, "", nil
	case "lan-tcp":
		if sess.LANTCPURL == "" || sess.LANTCPToken == "" {
			return "", false, "", errors.New("会话中未配置 --lan-tcp 与 --lan-token")
		}
		return sess.LANTCPURL, false, sess.LANTCPToken, nil
	default:
		return "", false, "", fmt.Errorf("不支持的 --mode: %s", mode)
	}
}

func applyAuthHeaders(req *http.Request, sess *fnauth.Session, useRelay bool, bearer string) {
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
		return
	}
	if cookies := sess.GatewayCookies(useRelay); cookies != "" {
		req.Header.Set("Cookie", cookies)
	}
}

func fetchHealthRaw(ctx context.Context, httpClient *http.Client, baseURL string, sess *fnauth.Session, useRelay bool, bearer string) (*protocol.HealthResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+defaultPrefix+"/api/health", nil)
	if err != nil {
		return nil, err
	}
	applyAuthHeaders(req, sess, useRelay, bearer)
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, &fnauth.AuthError{Code: fnauth.ErrCodeNetwork, Message: "health request failed", Err: err}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))

	if fnauth.AccessCodeChallengeDetected(resp, body) {
		return nil, &fnauth.AuthError{Code: fnauth.ErrCodeAccessCodeRequired, Message: "gateway requested Access Code"}
	}
	if fnauth.GatewayTokenRejected(resp, body) {
		return nil, &fnauth.AuthError{Code: fnauth.ErrCodeSessionExpired, Message: "fnos-token rejected by gateway"}
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, &fnauth.AuthError{Code: fnauth.ErrCodeAppUnavailable, Message: "FN Connect Lab app not running or not installed (HTTP 404)"}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &fnauth.AuthError{Code: fnauth.ErrCodeServerError, Message: fmt.Sprintf("health HTTP %d", resp.StatusCode)}
	}
	var h protocol.HealthResponse
	if err := json.Unmarshal(body, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

func fetchHealthWithAutoRecover(ctx context.Context, httpClient *http.Client, store *fnauth.EncryptedSessionStore, sess *fnauth.Session, useRelay bool, skipAuthToken bool) (*protocol.HealthResponse, error) {
	return fetchHealthOnTarget(ctx, httpClient, store, sess, sess.BaseURL, useRelay, "")
}

func fetchHealthOnTarget(ctx context.Context, httpClient *http.Client, store *fnauth.EncryptedSessionStore, sess *fnauth.Session, targetBase string, useRelay bool, bearer string) (*protocol.HealthResponse, error) {
	h, err := fetchHealthRaw(ctx, httpClient, targetBase, sess, useRelay, bearer)
	if err == nil {
		return h, nil
	}
	var ae *fnauth.AuthError
	if errors.As(err, &ae) && ae.Code == fnauth.ErrCodeSessionExpired && bearer == "" && sess.LongToken != "" {
		sc := &fnauth.SessionClient{HTTPClient: httpClient}
		rec, rErr := sc.Recover(ctx, sess, useRelay, true)
		if rErr != nil {
			return nil, rErr
		}
		*sess = *rec
		if store != nil {
			_ = store.Save(sess)
		}
		return fetchHealthRaw(ctx, httpClient, targetBase, sess, useRelay, bearer)
	}
	return nil, err
}

func runHTTPSEcho(ctx context.Context, httpClient *http.Client, baseURL string, sess *fnauth.Session, useRelay bool, bearer string, count, size int) (protocol.LatencySummary, error) {
	payload := strings.Repeat("A", size)
	var samples []float64
	for i := 0; i < count; i++ {
		t0 := time.Now()
		body, _ := json.Marshal(protocol.EchoRequest{ClientTimeNs: t0.UnixNano(), Payload: payload})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+defaultPrefix+"/api/echo", bytes.NewReader(body))
		if err != nil {
			return protocol.LatencySummary{}, err
		}
		req.Header.Set("Content-Type", "application/json")
		applyAuthHeaders(req, sess, useRelay, bearer)
		resp, err := httpClient.Do(req)
		if err != nil {
			return protocol.LatencySummary{}, err
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || fnauth.GatewayTokenRejected(resp, raw) {
			return protocol.LatencySummary{}, fmt.Errorf("echo failed HTTP %d", resp.StatusCode)
		}
		samples = append(samples, float64(time.Since(t0).Microseconds())/1000.0)
	}
	return protocol.SummarizeLatencies(samples), nil
}

func dialLabWS(ctx context.Context, httpClient *http.Client, httpURL string, sess *fnauth.Session, useRelay bool, bearer string) (*websocket.Conn, error) {
	u, err := url.Parse(httpURL)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	}
	headers := http.Header{}
	if bearer != "" {
		headers.Set("Authorization", "Bearer "+bearer)
	} else if cookies := sess.GatewayCookies(useRelay); cookies != "" {
		headers.Set("Cookie", cookies)
	}
	dCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, resp, err := websocket.Dial(dCtx, u.String(), &websocket.DialOptions{
		HTTPClient:      httpClient,
		HTTPHeader:      headers,
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		if resp != nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
			resp.Body.Close()
			if fnauth.AccessCodeChallengeDetected(resp, body) {
				return nil, &fnauth.AuthError{Code: fnauth.ErrCodeAccessCodeRequired, Message: "WS blocked by Access Code"}
			}
			if fnauth.GatewayTokenRejected(resp, body) {
				return nil, &fnauth.AuthError{Code: fnauth.ErrCodeSessionExpired, Message: "WS rejected expired fnos-token"}
			}
		}
		return nil, err
	}
	conn.SetReadLimit(protocol.MaxFrameSize)
	return conn, nil
}

func runWSEcho(ctx context.Context, httpClient *http.Client, baseURL string, sess *fnauth.Session, useRelay bool, bearer string, count, size int) (protocol.LatencySummary, error) {
	conn, err := dialLabWS(ctx, httpClient, baseURL+defaultPrefix+"/ws/echo", sess, useRelay, bearer)
	if err != nil {
		return protocol.LatencySummary{}, err
	}
	defer conn.Close(websocket.StatusNormalClosure, "done")

	payload := make([]byte, size)
	var buf []byte
	var samples []float64
	for i := 1; i <= count; i++ {
		t0 := time.Now()
		buf = protocol.EncodeFrame(buf, protocol.FrameHeader{
			Kind:       protocol.FrameKindProbeReq,
			Seq:        uint64(i),
			SendTimeNs: t0.UnixNano(),
		}, payload)
		if err := conn.Write(ctx, websocket.MessageBinary, buf); err != nil {
			return protocol.LatencySummary{}, err
		}
		if _, _, err := conn.Read(ctx); err != nil {
			return protocol.LatencySummary{}, err
		}
		samples = append(samples, float64(time.Since(t0).Microseconds())/1000.0)
	}
	return protocol.SummarizeLatencies(samples), nil
}

func runStreamBenchmark(
	ctx context.Context,
	httpClient *http.Client,
	store *fnauth.EncryptedSessionStore,
	sess *fnauth.Session,
	baseURL, mode string,
	useRelay bool,
	bearer string,
	cfg protocol.StreamConfig,
) (*protocol.StreamResult, error) {
	startedAt := time.Now()
	endAt := startedAt.Add(time.Duration(cfg.DurationSec) * time.Second)
	runCtx, cancel := context.WithDeadline(ctx, endAt)
	defer cancel()

	var bytesSent, bytesRecv, framesSent, framesRecv atomic.Int64
	var rttMu sync.Mutex
	var rtts []float64
	var disconnects int
	var reconnectsMs []float64
	backoff := time.Second

	for runCtx.Err() == nil {
		remSec := int(time.Until(endAt).Seconds()) + 1
		if remSec <= 0 {
			break
		}
		videoFlag := "0"
		if cfg.SimulateVideo {
			videoFlag = "1"
		}
		wsURL := fmt.Sprintf("%s%s/ws/stream?dir=%s&mbps=%.2f&duration=%d&frame_bytes=%d&video=%s&fps=%d",
			baseURL, defaultPrefix, cfg.Direction, cfg.TargetMbps, remSec, cfg.FrameBytes, videoFlag, cfg.FPS)

		dialStart := time.Now()
		conn, err := dialLabWS(runCtx, httpClient, wsURL, sess, useRelay, bearer)
		if err != nil {
			var ae *fnauth.AuthError
			if errors.As(err, &ae) && ae.Code == fnauth.ErrCodeSessionExpired && bearer == "" && sess.LongToken != "" {
				sc := &fnauth.SessionClient{HTTPClient: httpClient}
				if rec, rErr := sc.Recover(runCtx, sess, useRelay, true); rErr == nil {
					*sess = *rec
					if store != nil {
						_ = store.Save(sess)
					}
					continue
				}
			}
			disconnects++
			sleepWithJitter(runCtx, backoff)
			backoff = minDur(backoff*2, maxReconnectBackoff)
			continue
		}
		if disconnects > 0 {
			reconnectsMs = append(reconnectsMs, round3(float64(time.Since(dialStart).Microseconds())/1000.0))
		}
		connOpenedAt := time.Now()

		connCtx, connCancel := context.WithCancel(runCtx)
		pending := make(map[uint64]time.Time)
		var writeMu sync.Mutex
		writeBin := func(data []byte) error {
			writeMu.Lock()
			defer writeMu.Unlock()
			wCtx, c := context.WithTimeout(connCtx, 10*time.Second)
			defer c()
			if err := conn.Write(wCtx, websocket.MessageBinary, data); err != nil {
				return err
			}
			bytesSent.Add(int64(len(data)))
			framesSent.Add(1)
			return nil
		}

		var wg sync.WaitGroup
		// Interleaved full-load RTT probes every 250ms
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(250 * time.Millisecond)
			defer ticker.Stop()
			var pSeq uint64
			for {
				select {
				case <-connCtx.Done():
					return
				case <-ticker.C:
					pSeq++
					now := time.Now()
					rttMu.Lock()
					pending[pSeq] = now
					rttMu.Unlock()
					frame := protocol.EncodeFrame(nil, protocol.FrameHeader{
						Kind:       protocol.FrameKindProbeReq,
						Seq:        pSeq,
						SendTimeNs: now.UnixNano(),
					}, make([]byte, 32))
					if err := writeBin(frame); err != nil {
						connCancel()
						return
					}
				}
			}
		}()

		// Uplink generator for "up" and "bi"
		if cfg.Direction == "up" || cfg.Direction == "bi" {
			wg.Add(1)
			go func() {
				defer wg.Done()
				payload := make([]byte, cfg.FrameBytes)
				bytesPerSec := (cfg.TargetMbps * 1_000_000.0) / 8.0
				var seq uint64
				var sentLocal int64
				var buf []byte
				t0 := time.Now()
				for connCtx.Err() == nil {
					seq++
					curSize := cfg.FrameBytes
					kind := protocol.FrameKindData
					if cfg.SimulateVideo {
						if seq%uint64(maxInt(cfg.FPS, 30)*2) == 1 {
							kind = protocol.FrameKindVideoKey
							curSize = minInt(cfg.FrameBytes*3, 56000)
						} else {
							kind = protocol.FrameKindVideoP
						}
						if len(payload) < curSize {
							payload = make([]byte, curSize)
						}
					}
					buf = protocol.EncodeFrame(buf, protocol.FrameHeader{
						Kind:       kind,
						Flags:      protocol.FlagDropEligible,
						Seq:        seq,
						SendTimeNs: time.Now().UnixNano(),
					}, payload[:curSize])
					if err := writeBin(buf); err != nil {
						connCancel()
						return
					}
					sentLocal += int64(len(buf))
					expected := time.Duration(float64(sentLocal) / bytesPerSec * float64(time.Second))
					if wait := expected - time.Since(t0); wait > time.Millisecond {
						timer := time.NewTimer(wait)
						select {
						case <-connCtx.Done():
							timer.Stop()
							return
						case <-timer.C:
						}
					}
				}
			}()
		}

		// Reader loop
		cleanDone := false
		for connCtx.Err() == nil {
			typ, data, err := conn.Read(connCtx)
			if err != nil {
				break
			}
			if typ == websocket.MessageText && strings.Contains(string(data), "stream_done") {
				cleanDone = true
				connCancel()
				break
			}
			if typ == websocket.MessageBinary {
				bytesRecv.Add(int64(len(data)))
				framesRecv.Add(1)
				if h, _, err := protocol.DecodeFrame(data); err == nil && h.Kind == protocol.FrameKindProbeResp {
					rttMu.Lock()
					if sentAt, ok := pending[h.Seq]; ok {
						rtts = append(rtts, float64(time.Since(sentAt).Microseconds())/1000.0)
						delete(pending, h.Seq)
					}
					rttMu.Unlock()
				}
			}
		}
		connCancel()
		wg.Wait()
		conn.Close(websocket.StatusNormalClosure, "done")

		if cleanDone || runCtx.Err() != nil {
			break
		}
		disconnects++
		if time.Since(connOpenedAt) >= healthyReconnectSpan {
			backoff = time.Second
		} else {
			backoff = minDur(backoff*2, maxReconnectBackoff)
		}
		sleepWithJitter(runCtx, backoff)
	}

	dur := time.Since(startedAt).Seconds()
	if dur <= 0 {
		dur = 0.001
	}
	return &protocol.StreamResult{
		Endpoint:             baseURL,
		TransportMode:        mode,
		Direction:            cfg.Direction,
		TargetMbps:           cfg.TargetMbps,
		DurationSec:          round3(dur),
		BytesSent:            bytesSent.Load(),
		BytesReceived:        bytesRecv.Load(),
		FramesSent:           framesSent.Load(),
		FramesReceived:       framesRecv.Load(),
		TxMbps:               round3((float64(bytesSent.Load()) * 8.0) / (dur * 1_000_000.0)),
		RxMbps:               round3((float64(bytesRecv.Load()) * 8.0) / (dur * 1_000_000.0)),
		EstimatedTotalMB:     round3(float64(bytesSent.Load()+bytesRecv.Load()) / (1024 * 1024)),
		Latency:              protocol.SummarizeLatencies(rtts),
		Disconnects:          disconnects,
		ReconnectDurationsMs: reconnectsMs,
		StartedAt:            startedAt.UTC(),
		FinishedAt:           time.Now().UTC(),
		Notes:                "Traffic MB is an application-layer estimate, not official FN Connect billing.",
	}, nil
}

func createRelayRoom(ctx context.Context, httpClient *http.Client, baseURL string, sess *fnauth.Session, useRelay bool, bearer string, dropOldest bool) (*protocol.RoomInfo, error) {
	body, _ := json.Marshal(protocol.CreateRoomRequest{
		Name:       "lab-pair",
		DropOldest: dropOldest,
		QueueDepth: 128,
		TTLSeconds: 3600,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+defaultPrefix+"/api/rooms", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	applyAuthHeaders(req, sess, useRelay, bearer)
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("create room failed HTTP %d: %s", resp.StatusCode, string(raw))
	}
	var out struct {
		OK   bool              `json:"ok"`
		Room protocol.RoomInfo `json:"room"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out.Room, nil
}

func promptLine(label string) string {
	fmt.Print(label)
	r := bufio.NewReader(os.Stdin)
	line, _ := r.ReadString('\n')
	return strings.TrimSpace(line)
}

func sleepWithJitter(ctx context.Context, base time.Duration) {
	jitterMax := int64(base / 4)
	if jitterMax > 0 {
		if n, err := rand.Int(rand.Reader, big.NewInt(jitterMax)); err == nil {
			base += time.Duration(n.Int64())
		}
	}
	timer := time.NewTimer(base)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func round3(v float64) float64 {
	return float64(int(v*1000+0.5)) / 1000.0
}
