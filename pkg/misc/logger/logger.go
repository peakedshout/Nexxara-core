package logger

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/peakedshout/Nexxara-core/pkg/misc/ctxtool"
	"github.com/peakedshout/Nexxara-core/pkg/misc/tmap"
)

// Logger is the structured logging interface backed by Go's standard log/slog
// with dynamic multi-subscriber log streaming (AddLoggerCopy / SyncLoggerCopy).
type Logger interface {
	Clone(name string) Logger
	Level() LogLevel
	Slog() *slog.Logger
	SyncLoggerCopy(ctx context.Context, w io.Writer) error
	AddLoggerCopy(w io.Writer)
	DelLoggerCopy(w io.Writer)
	SetLoggerLevel(level LogLevel)
	SetLoggerStack(need bool)
	SetLoggerColor(need bool)
	SetLoggerFormat(format string) // "text" (default) | "json"
	SetRingBuffer(rb *RingBuffer)
	RingBuffer() *RingBuffer
	Debug(a ...any)
	Info(a ...any)
	Warn(a ...any)
	Log(a ...any)
	Error(a ...any)
	Fatal(a ...any)
	Debugf(format string, a ...any)
	Infof(format string, a ...any)
	Warnf(format string, a ...any)
	Logf(format string, a ...any)
	Errorf(format string, a ...any)
	Fatalf(format string, a ...any)
}

type LogLevel int8

func (l LogLevel) String() string {
	idx := int(l) + 2
	if idx < 0 || idx >= len(logShow) {
		return LogLevelStrINFO
	}
	return logShow[idx]
}

const (
	LogLevelAll LogLevel = iota - 2
	LogLevelDebug
	LogLevelInfo
	LogLevelWarn
	LogLevelLog
	LogLevelError
	LogLevelFatal
	LogLevelOff
)

const (
	LogLevelStrALL   = "ALL"
	LogLevelStrDEBUG = "DEBUG"
	LogLevelStrINFO  = "INFO"
	LogLevelStrWARN  = "WARN"
	LogLevelStrLog   = "Log"
	LogLevelStrERROR = "ERROR"
	LogLevelStrFATAL = "FATAL"
	LogLevelStrOFF   = "OFF"
)

// slog level constants mapped cleanly onto slog's integer scale.
const (
	slogLevelAll   = slog.Level(-8)
	slogLevelLog   = slog.Level(6)  // between Warn(4) and Error(8)
	slogLevelFatal = slog.Level(12) // above Error(8)
	slogLevelOff   = slog.Level(100)
)

func toSlogLevel(l LogLevel) slog.Level {
	switch l {
	case LogLevelAll:
		return slogLevelAll
	case LogLevelDebug:
		return slog.LevelDebug
	case LogLevelInfo:
		return slog.LevelInfo
	case LogLevelWarn:
		return slog.LevelWarn
	case LogLevelLog:
		return slogLevelLog
	case LogLevelError:
		return slog.LevelError
	case LogLevelFatal:
		return slogLevelFatal
	case LogLevelOff:
		return slogLevelOff
	default:
		return slog.LevelInfo
	}
}

type fanoutWriter struct {
	mu       sync.Mutex
	listener *tmap.SyncMap[io.Writer, context.CancelCauseFunc]
}

func (f *fanoutWriter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listener.Range(func(w io.Writer, cl context.CancelCauseFunc) bool {
		if _, err := w.Write(p); err != nil && cl != nil {
			cl(err)
		}
		return true
	})
	return len(p), nil
}

type slogLogger struct {
	name      string
	lock      sync.RWMutex
	level     LogLevel
	levelVar  *slog.LevelVar
	needStack bool
	needColor bool
	format    string // "text" | "json"
	stackSkip int
	listener  *tmap.SyncMap[io.Writer, context.CancelCauseFunc]
	out       *fanoutWriter
	ring      *RingBuffer
	rootSl    *slog.Logger
	sl        *slog.Logger
	isGlobal  atomic.Bool
}

// Init creates a new slog-backed Logger writing to os.Stderr by default.
func Init(name string) Logger {
	lv := &slog.LevelVar{}
	lv.Set(toSlogLevel(LogLevelInfo))
	lm := &tmap.SyncMap[io.Writer, context.CancelCauseFunc]{}
	fw := &fanoutWriter{listener: lm}
	l := &slogLogger{
		name:      name,
		level:     LogLevelInfo,
		levelVar:  lv,
		needColor: true,
		format:    "text",
		stackSkip: 7,
		listener:  lm,
		out:       fw,
	}
	l.rebuildSlogLocked()
	l.AddLoggerCopy(os.Stderr)
	return l
}

func (l *slogLogger) rebuildSlogLocked() {
	opts := &slog.HandlerOptions{
		Level: l.levelVar,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.LevelKey {
				if lvl, ok := a.Value.Any().(slog.Level); ok {
					switch lvl {
					case slogLevelLog:
						a.Value = slog.StringValue("LOG")
					case slogLevelFatal:
						a.Value = slog.StringValue("FATAL")
					}
				}
			}
			return a
		},
	}
	var h slog.Handler
	if strings.EqualFold(l.format, "json") {
		h = slog.NewJSONHandler(l.out, opts)
	} else {
		h = slog.NewTextHandler(l.out, opts)
	}
	if l.ring != nil {
		h = &teeRingHandler{inner: h, ring: l.ring}
	}
	sl := slog.New(h)
	l.rootSl = sl
	if l.name != "" {
		sl = sl.With("component", l.name)
	}
	l.sl = sl
	if l.isGlobal.Load() {
		slog.SetDefault(l.rootSl)
	}
}

func (l *slogLogger) Clone(name string) Logger {
	l.lock.RLock()
	defer l.lock.RUnlock()
	if name == "" {
		name = l.name
	}
	lv := &slog.LevelVar{}
	lv.Set(toSlogLevel(l.level))
	nl := &slogLogger{
		name:      name,
		level:     l.level,
		levelVar:  lv,
		needStack: l.needStack,
		needColor: l.needColor,
		format:    l.format,
		stackSkip: l.stackSkip,
		listener:  l.listener,
		out:       l.out,
		ring:      l.ring,
	}
	nl.rebuildSlogLocked()
	return nl
}

func (l *slogLogger) Level() LogLevel {
	l.lock.RLock()
	defer l.lock.RUnlock()
	return l.level
}

func (l *slogLogger) Slog() *slog.Logger {
	l.lock.RLock()
	defer l.lock.RUnlock()
	return l.sl
}

func (l *slogLogger) SyncLoggerCopy(ctx context.Context, w io.Writer) error {
	tmpCtx, tmpCl := context.WithCancelCause(ctx)
	l.listener.Store(w, tmpCl)
	defer l.listener.Delete(w)
	return ctxtool.Wait(tmpCtx)
}

func (l *slogLogger) AddLoggerCopy(w io.Writer) {
	if w == nil {
		return
	}
	l.listener.Store(w, nil)
}

func (l *slogLogger) DelLoggerCopy(w io.Writer) {
	if w == nil {
		return
	}
	l.listener.Delete(w)
}

func (l *slogLogger) SetLoggerLevel(level LogLevel) {
	l.lock.Lock()
	l.level = level
	l.levelVar.Set(toSlogLevel(level))
	l.lock.Unlock()
}

func (l *slogLogger) SetLoggerStack(need bool) {
	l.lock.Lock()
	l.needStack = need
	l.lock.Unlock()
}

func (l *slogLogger) SetLoggerColor(need bool) {
	l.lock.Lock()
	l.needColor = need
	l.lock.Unlock()
}

func (l *slogLogger) SetLoggerFormat(format string) {
	f := strings.ToLower(strings.TrimSpace(format))
	if f != "json" {
		f = "text"
	}
	l.lock.Lock()
	l.format = f
	l.rebuildSlogLocked()
	l.lock.Unlock()
}

func (l *slogLogger) SetRingBuffer(rb *RingBuffer) {
	l.lock.Lock()
	l.ring = rb
	l.rebuildSlogLocked()
	l.lock.Unlock()
}

func (l *slogLogger) RingBuffer() *RingBuffer {
	l.lock.RLock()
	defer l.lock.RUnlock()
	return l.ring
}

func (l *slogLogger) Debug(a ...any)                 { l.emit(LogLevelDebug, a...) }
func (l *slogLogger) Info(a ...any)                  { l.emit(LogLevelInfo, a...) }
func (l *slogLogger) Warn(a ...any)                  { l.emit(LogLevelWarn, a...) }
func (l *slogLogger) Log(a ...any)                   { l.emit(LogLevelLog, a...) }
func (l *slogLogger) Error(a ...any)                 { l.emit(LogLevelError, a...) }
func (l *slogLogger) Fatal(a ...any)                 { l.emit(LogLevelFatal, a...) }
func (l *slogLogger) Debugf(format string, a ...any) { l.emitFormatted(LogLevelDebug, format, a...) }
func (l *slogLogger) Infof(format string, a ...any)  { l.emitFormatted(LogLevelInfo, format, a...) }
func (l *slogLogger) Warnf(format string, a ...any)  { l.emitFormatted(LogLevelWarn, format, a...) }
func (l *slogLogger) Logf(format string, a ...any)   { l.emitFormatted(LogLevelLog, format, a...) }
func (l *slogLogger) Errorf(format string, a ...any) { l.emitFormatted(LogLevelError, format, a...) }
func (l *slogLogger) Fatalf(format string, a ...any) { l.emitFormatted(LogLevelFatal, format, a...) }

func (l *slogLogger) emitFormatted(level LogLevel, format string, a ...any) {
	l.emit(level, fmt.Sprintf(format, a...))
}

// emit logs via log/slog. Structured calls of the form (msg, k1, v1, k2, v2, ...)
// are emitted as first-class slog key-value attributes; free-form variadic arguments
// fall back cleanly to a single formatted message.
// LogLevelError logs an error record and never panics; only explicit Fatal exits.
func (l *slogLogger) emit(level LogLevel, a ...any) {
	l.lock.RLock()
	curLevel := l.level
	needStack := l.needStack
	skip := l.stackSkip
	sl := l.sl
	l.lock.RUnlock()

	if level < curLevel || curLevel == LogLevelOff {
		return
	}

	msg, attrs := splitMsgAndAttrs(a)
	if needStack {
		attrs = append(attrs, slog.String("stack", safeStack(skip)))
	}
	sl.Log(context.Background(), toSlogLevel(level), msg, attrs...)

	if level == LogLevelFatal {
		os.Exit(1)
	}
}

func splitMsgAndAttrs(a []any) (string, []any) {
	if len(a) == 0 {
		return "", nil
	}
	// Recognize idiomatic slog style: (msg string, key1 string, val1 any, ...).
	if msg, ok := a[0].(string); ok && len(a) >= 3 && (len(a)-1)%2 == 0 {
		allKeysStrings := true
		for i := 1; i < len(a); i += 2 {
			k, ok := a[i].(string)
			if !ok || strings.TrimSpace(k) == "" || strings.ContainsAny(k, " \t\n") {
				allKeysStrings = false
				break
			}
		}
		if allKeysStrings {
			return msg, a[1:]
		}
	}
	return Sprint(a...), nil
}

func safeStack(skip int) string {
	lines := strings.Split(string(debug.Stack()), "\n")
	if skip < 0 {
		skip = 0
	}
	if skip >= len(lines) {
		return strings.Join(lines, "\n")
	}
	return strings.Join(lines[skip:], "\n")
}

var logShow = []string{LogLevelStrALL, LogLevelStrDEBUG, LogLevelStrINFO, LogLevelStrWARN, LogLevelStrLog, LogLevelStrERROR, LogLevelStrFATAL, LogLevelStrOFF}

func Sprint(a ...any) string {
	return strings.TrimSuffix(fmt.Sprintln(a...), "\n")
}

func SprintConn(conn net.Conn, a ...any) string {
	if conn == nil {
		return Sprint("[", "(No network) nil -> nil", "] :", Sprint(a...))
	}
	return Sprint("[(", conn.LocalAddr().Network(), ")", conn.LocalAddr().String(), "->", conn.RemoteAddr().String(), "] :", Sprint(a...))
}

var (
	gLogger       *slogLogger
	globalOwnerMu sync.Mutex
	globalOwner   *slogLogger
)

// SetGlobalDefault installs l's underlying slog handler (level, format, and fanout outputs
// including log files) as Go's process-wide slog.Default() so all subsystems using log/slog
// automatically honor ManagerConfig.Logger settings without inheriting a fixed component label.
func SetGlobalDefault(l Logger) {
	sl, ok := l.(*slogLogger)
	if !ok || sl == nil {
		return
	}
	globalOwnerMu.Lock()
	if globalOwner != nil && globalOwner != sl {
		globalOwner.isGlobal.Store(false)
	}
	globalOwner = sl
	sl.isGlobal.Store(true)
	globalOwnerMu.Unlock()

	sl.lock.RLock()
	root := sl.rootSl
	sl.lock.RUnlock()
	if root != nil {
		slog.SetDefault(root)
	}
}

func init() {
	gLogger = Init("default").(*slogLogger)
	gLogger.stackSkip += 2
}

func SyncLoggerCopy(ctx context.Context, w io.Writer) error { return gLogger.SyncLoggerCopy(ctx, w) }
func AddLoggerCopy(w io.Writer)                             { gLogger.AddLoggerCopy(w) }
func DelLoggerCopy(w io.Writer)                             { gLogger.DelLoggerCopy(w) }
func SetLoggerLevel(level LogLevel)                         { gLogger.SetLoggerLevel(level) }
func SetLoggerStack(need bool)                              { gLogger.SetLoggerStack(need) }
func SetLoggerColor(need bool)                              { gLogger.SetLoggerColor(need) }
func SetLoggerFormat(format string)                         { gLogger.SetLoggerFormat(format) }
func DefaultSlog() *slog.Logger                             { return gLogger.Slog() }

func Debug(a ...any)                 { gLogger.Debug(a...) }
func Info(a ...any)                  { gLogger.Info(a...) }
func Warn(a ...any)                  { gLogger.Warn(a...) }
func Log(a ...any)                   { gLogger.Log(a...) }
func Error(a ...any)                 { gLogger.Error(a...) }
func Fatal(a ...any)                 { gLogger.Fatal(a...) }
func Debugf(format string, a ...any) { gLogger.Debugf(format, a...) }
func Infof(format string, a ...any)  { gLogger.Infof(format, a...) }
func Warnf(format string, a ...any)  { gLogger.Warnf(format, a...) }
func Logf(format string, a ...any)   { gLogger.Logf(format, a...) }
func Errorf(format string, a ...any) { gLogger.Errorf(format, a...) }
func Fatalf(format string, a ...any) { gLogger.Fatalf(format, a...) }

func GetLogLevel(level string) LogLevel {
	for i, one := range logShow {
		if strings.EqualFold(strings.TrimSpace(level), one) {
			return LogLevel(i - 2)
		}
	}
	return LogLevelInfo
}

func GetLogLevelStrList() []string {
	return logShow
}
