package model

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/misc/ctxtool"
	"github.com/peakedshout/Nexxara-core/pkg/misc/logger"
)

const (
	defaultLogMaxSizeMB  = 20
	maxLogMaxSizeMB      = 1024
	defaultLogMaxBackups = 5
	maxLogMaxBackups     = 50
)

// MakeLogger applies logger behavior from config (including in-memory ring buffer sizing and
// size-rotated disk log output). When a workspace base directory is attached via
// SetBaseDirContext, LogFile and rotated backups are strictly confined inside that workspace
// via os.Root so untrusted service configs cannot escape.
func (cfg *LoggerConfig) MakeLogger(ctx context.Context, l logger.Logger) {
	if cfg == nil || l == nil {
		return
	}
	l.SetLoggerStack(cfg.NeedStack)
	l.SetLoggerLevel(logger.GetLogLevel(cfg.LogLevel))
	l.SetLoggerColor(cfg.NeedColor)
	if cfg.Format != "" {
		l.SetLoggerFormat(cfg.Format)
	}
	if cfg.BufferLines > 0 {
		if rb := l.RingBuffer(); rb != nil {
			rb.Resize(cfg.BufferLines)
		} else {
			l.SetRingBuffer(logger.NewRingBuffer(cfg.BufferLines))
		}
	}

	logPath := strings.TrimSpace(cfg.LogFile)
	if logPath == "" {
		return
	}
	maxMB := cfg.MaxSizeMB
	if maxMB <= 0 {
		maxMB = defaultLogMaxSizeMB
	}
	if maxMB > maxLogMaxSizeMB {
		maxMB = maxLogMaxSizeMB
	}
	maxBackups := cfg.MaxBackups
	if maxBackups <= 0 {
		maxBackups = defaultLogMaxBackups
	}
	if maxBackups > maxLogMaxBackups {
		maxBackups = maxLogMaxBackups
	}
	maxBytes := int64(maxMB) << 20

	baseDir := GetBaseDirContext(ctx)
	var relPath string
	if baseDir != "" {
		absPath, err := ResolvePathInWorkspace(baseDir, logPath)
		if err != nil {
			l.Warn("refusing log file outside workspace", "path", logPath, "err", err)
			return
		}
		rel, err := filepath.Rel(baseDir, absPath)
		if err != nil {
			l.Warn("failed to resolve relative log file path", "path", logPath, "err", err)
			return
		}
		relPath = rel
	}

	firstOpen := true
	openWriter := func() (io.WriteCloser, error) {
		clearOnOpen := cfg.Clear && firstOpen
		firstOpen = false
		return newRotatingLogWriter(baseDir, relPath, logPath, clearOnOpen, maxBytes, maxBackups)
	}

	go func() {
		loggedErr := false
		_ = ctxtool.RunTimerFunc(ctx, 1*time.Second, func(ctx context.Context) error {
			writeCloser, err := openWriter()
			if err != nil {
				if !loggedErr {
					l.Warn("failed to open log file", "path", logPath, "err", err)
					loggedErr = true
				}
				return nil
			}
			loggedErr = false
			_ = l.SyncLoggerCopy(ctx, writeCloser)
			_ = writeCloser.Close()
			return nil
		})
	}()
}

// rotatingLogWriter writes log records to disk with size-based rotation and optional
// os.Root workspace confinement.
type rotatingLogWriter struct {
	mu         sync.Mutex
	baseDir    string
	relPath    string
	absPath    string
	maxBytes   int64
	maxBackups int

	f    *os.File
	size int64
}

func newRotatingLogWriter(baseDir, relPath, absPath string, clear bool, maxBytes int64, maxBackups int) (*rotatingLogWriter, error) {
	w := &rotatingLogWriter{
		baseDir:    baseDir,
		relPath:    relPath,
		absPath:    absPath,
		maxBytes:   maxBytes,
		maxBackups: maxBackups,
	}
	if err := w.openLocked(clear); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *rotatingLogWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		if err := w.openLocked(false); err != nil {
			return 0, err
		}
	}
	if w.maxBytes > 0 && w.size > 0 && w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingLogWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	return err
}

func (w *rotatingLogWriter) openLocked(clear bool) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_APPEND
	if clear {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	if w.baseDir != "" {
		root, err := os.OpenRoot(w.baseDir)
		if err != nil {
			return err
		}
		defer root.Close()
		if err := ensureRootParentDirs(root, w.relPath); err != nil {
			return err
		}
		f, err := root.OpenFile(w.relPath, flags, 0o600)
		if err != nil {
			return err
		}
		info, serr := f.Stat()
		w.f = f
		if serr == nil {
			w.size = info.Size()
		} else {
			w.size = 0
		}
		return nil
	}
	if dir := filepath.Dir(w.absPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(w.absPath, flags, 0o600)
	if err != nil {
		return err
	}
	info, serr := f.Stat()
	w.f = f
	if serr == nil {
		w.size = info.Size()
	} else {
		w.size = 0
	}
	return nil
}

func (w *rotatingLogWriter) rotateLocked() error {
	if w.f != nil {
		_ = w.f.Close()
		w.f = nil
	}
	if w.baseDir != "" {
		root, err := os.OpenRoot(w.baseDir)
		if err != nil {
			return err
		}
		defer root.Close()
		if err := rotateInRoot(root, w.relPath, w.maxBackups); err != nil {
			return err
		}
	} else {
		if err := rotateOnOS(w.absPath, w.maxBackups); err != nil {
			return err
		}
	}
	return w.openLocked(true)
}

func ensureRootParentDirs(root *os.Root, relPath string) error {
	dir := filepath.Dir(filepath.Clean(relPath))
	if dir == "" || dir == "." {
		return nil
	}
	parts := strings.Split(filepath.ToSlash(dir), "/")
	cur := ""
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if cur == "" {
			cur = p
		} else {
			cur += "/" + p
		}
		if err := root.Mkdir(cur, 0o700); err != nil && !os.IsExist(err) {
			// Check if directory already exists when Mkdir returns an underlying error.
			if st, serr := root.Stat(cur); serr != nil || !st.IsDir() {
				return err
			}
		}
	}
	return nil
}

func backupPath(base string, idx int) string {
	return fmt.Sprintf("%s.%d", base, idx)
}

func rotateInRoot(root *os.Root, relPath string, maxBackups int) error {
	if maxBackups <= 0 {
		_ = root.Remove(relPath)
		return nil
	}
	_ = root.Remove(backupPath(relPath, maxBackups))
	for i := maxBackups - 1; i >= 1; i-- {
		src := backupPath(relPath, i)
		dst := backupPath(relPath, i+1)
		if _, err := root.Stat(src); err == nil {
			_ = root.Rename(src, dst)
		}
	}
	if _, err := root.Stat(relPath); err == nil {
		if err := root.Rename(relPath, backupPath(relPath, 1)); err != nil {
			return err
		}
	}
	return nil
}

func rotateOnOS(absPath string, maxBackups int) error {
	if maxBackups <= 0 {
		_ = os.Remove(absPath)
		return nil
	}
	_ = os.Remove(backupPath(absPath, maxBackups))
	for i := maxBackups - 1; i >= 1; i-- {
		src := backupPath(absPath, i)
		dst := backupPath(absPath, i+1)
		if _, err := os.Stat(src); err == nil {
			_ = os.Rename(src, dst)
		}
	}
	if _, err := os.Stat(absPath); err == nil {
		if err := os.Rename(absPath, backupPath(absPath, 1)); err != nil {
			return err
		}
	}
	return nil
}
