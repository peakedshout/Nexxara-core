package model

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"reflect"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"go.yaml.in/yaml/v4"
)

// configTagInvalidError reports a config tag mismatch with expected context.
func configTagInvalidError(expected string, actual any) error {
	return fmt.Errorf("config tag is invalid: expected %q, got %v", expected, actual)
}

// unsupportedConfigTypeError reports that the payload format cannot be detected.
func unsupportedConfigTypeError(target string) error {
	return fmt.Errorf("load config %s: unsupported content type, expected json/yaml/toml", target)
}

// unsupportedConfigExtError reports that the output file suffix is unsupported.
func unsupportedConfigExtError(ext string) error {
	return fmt.Errorf("unsupported config extension %q, expected .json/.yaml/.toml", ext)
}

// LoadUrlData loads config content from a URL or local file.
func LoadUrlData[T any](ctx context.Context, urlStr string, body *T) error {
	u, err := url.Parse(urlStr)
	if err != nil {
		return err
	}
	switch u.Scheme {
	case "http", "https":
		return httpLoadUrlData(ctx, urlStr, body)
	case "file", "":
		return fileLoadUrlData(ctx, urlStr, body)
	default:
		return ErrNotSupportUrlScheme
	}
}

// httpLoadUrlData fetches config over HTTP and decodes it (disabled by default for SSRF safety).
func httpLoadUrlData[T any](ctx context.Context, urlStr string, body *T) error {
	if !AllowRemoteConfigURLs() {
		return fmt.Errorf("get url %s: %w", urlStr, ErrRemoteURLDisabled)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return fmt.Errorf("get url %s error: %w", urlStr, err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("get url %s error: %w", urlStr, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("get url %s bad response code: %d", urlStr, resp.StatusCode)
	}
	bs, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return fmt.Errorf("get url %s error: %w", urlStr, err)
	}
	err = LoadConfig(ctx, bs, body)
	if err != nil {
		return fmt.Errorf("get url %s error: %w", urlStr, err)
	}
	return nil
}

// fileLoadUrlData reads config from a local file (confined inside workspace os.Root when baseDir is set) and decodes it.
func fileLoadUrlData[T any](ctx context.Context, urlStr string, body *T) error {
	baseDir := GetBaseDirContext(ctx)
	target := urlStr
	if u, err := url.Parse(urlStr); err == nil && u.Scheme == "file" {
		target = u.Path
	}
	bs, err := ReadFileInWorkspace(baseDir, target)
	if err != nil {
		return fmt.Errorf("get url %s error: %w", urlStr, err)
	}
	err = LoadConfig(ctx, bs, body)
	if err != nil {
		return fmt.Errorf("get url %s error: %w", urlStr, err)
	}
	return nil
}

// Checkout recursively expands URL-backed config references.
func Checkout[T any](ctx context.Context, a *T, s ...int) error {
	if len(s) != 0 {
		if s[0] <= 0 {
			return errors.New("check1 url link stack overflow 5")
		}
	} else {
		s = []int{5}
	}
	aURL := getFieldValue[*string](a, "Url")
	if aURL != nil {
		u := *aURL
		var t T
		*a = t
		err := LoadUrlData(ctx, u, a)
		if err != nil {
			return err
		}
		s[0]--
		return Checkout[T](ctx, a, s[0])
	}
	return nil
}

// getFieldValue returns the named struct field value.
func getFieldValue[T any](a any, fname string) T {
	t, _ := getFieldValue2[T](a, fname)
	return t
}

// getFieldValue2 returns the named struct field value and reflect handle.
func getFieldValue2[T any](a any, fname string) (T, reflect.Value) {
	vf := reflect.ValueOf(a).Elem()
	_, ok := vf.Type().FieldByName(fname)
	if !ok {
		var t T
		return t, reflect.ValueOf(t)
	}
	v := vf.FieldByName(fname)
	if v.Interface() == nil {
		var t T
		return t, reflect.ValueOf(t)
	}
	return v.Interface().(T), v
}

// LoadConfig decodes config bytes and performs checkout.
func LoadConfig[T any](ctx context.Context, bs []byte, body *T) error {
	return loadConfig[T](ctx, bs, body, true)
}

func loadConfig[T any](ctx context.Context, bs []byte, body *T, checkout bool) error {
	var tag string
	tf := reflect.TypeOf(body).Elem()
	s, ok := tf.FieldByName("ConfigTag")
	if ok {
		tag = s.Tag.Get("tag")
	}

	fn := func() error {
		if tag != "" {
			vf := reflect.ValueOf(body).Elem()
			vTag := vf.FieldByName("ConfigTag")
			if !vTag.IsValid() || vTag.Kind() != reflect.String {
				return configTagInvalidError(tag, "<invalid>")
			}
			if tag != vTag.String() {
				return configTagInvalidError(tag, vTag.String())
			}
		}
		if !checkout {
			return nil
		}
		return Checkout(ctx, body)
	}

	if json.Valid(bs) {
		if err := json.Unmarshal(bs, body); err != nil {
			return err
		}
		return fn()
	}
	yamlErr := yaml.Unmarshal(bs, body)
	if yamlErr == nil {
		return fn()
	}
	var tomlMap map[string]any
	if tomlErr := toml.Unmarshal(bs, &tomlMap); tomlErr == nil && len(tomlMap) > 0 {
		if err := decodeMapToStruct(tomlMap, body); err != nil {
			return err
		}
		return fn()
	}
	var yamlProbe map[string]any
	if yaml.Unmarshal(bs, &yamlProbe) == nil {
		return yamlErr
	}
	return unsupportedConfigTypeError(tf.String())
}

// LoadConfigOnly decodes config bytes without checkout.
func LoadConfigOnly[T any](bs []byte, body *T) error {
	return loadConfig[T](context.Background(), bs, body, false)
}

// CheckFileExt reports whether the file extension is supported.
func CheckFileExt(p string) bool {
	ext := path.Ext(p)
	return ext == ".json" || ext == ".yaml" || ext == ".toml"
}

// SaveConfigTagBytes validates config bytes by tag and saves them.
func SaveConfigTagBytes(p string, bs []byte, tag ConfigTag) error {
	switch tag {
	case ConfigTagManager:
		return SaveConfigTBytes[ManagerConfig](p, bs)
	case ConfigTagService:
		return SaveConfigTBytes[ServiceConfig](p, bs)
	default:
		return fmt.Errorf("save config tag bytes %q: unsupported config tag", tag)
	}
}

// SaveConfigTBytes decodes config bytes and saves them using the target suffix.
func SaveConfigTBytes[T any](p string, bs []byte) error {
	ext := path.Ext(p)
	if ext == "" {
		var tomlProbe map[string]any
		switch {
		case json.Valid(bs):
			p += ".json"
		case toml.Unmarshal(bs, &tomlProbe) == nil && len(tomlProbe) > 0:
			p += ".toml"
		default:
			p += ".yaml"
		}
	}
	var body T
	err := LoadConfigOnly(bs, &body)
	if err != nil {
		return err
	}
	return SaveConfig(p, &body)
}

// SaveConfig writes the config using the file suffix encoder.
func SaveConfig[T any](p string, body *T) error {
	var tag string
	tf := reflect.TypeOf(body).Elem()
	s, ok := tf.FieldByName("ConfigTag")
	if ok {
		tag = s.Tag.Get("tag")
		if tag != "" {
			vf := reflect.ValueOf(body).Elem()
			vTag := vf.FieldByName("ConfigTag")
			if vTag.Kind() != reflect.String {
				return configTagInvalidError(tag, "<invalid>")
			}
			vTag.SetString(tag)
		}
	}

	ext := path.Ext(p)
	switch ext {
	case ".json":
		bs, err := json.MarshalIndent(body, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(p, bs, 0666)
	case ".yaml":
		bs, err := yaml.Marshal(body)
		if err != nil {
			return err
		}
		return os.WriteFile(p, bs, 0666)
	case ".toml":
		bs, err := toml.Marshal(body)
		if err != nil {
			return err
		}
		return os.WriteFile(p, bs, 0666)
	default:
		return unsupportedConfigExtError(ext)
	}
}

// Output serializes config content in the requested format.
func Output[T any](body *T, t ...string) ([]byte, error) {
	format := CfgTypeYaml
	if len(t) != 0 && t[0] != "" {
		format = t[0]
	}
	switch format {
	case CfgTypeJson:
		return json.MarshalIndent(body, "", "  ")
	case CfgTypeYaml:
		return yaml.Marshal(body)
	case CfgTypeToml:
		return toml.Marshal(body)
	default:
		return nil, fmt.Errorf("unsupported output format %q, expected json/yaml/toml", format)
	}
}

// Checkout expands the service config and validates its engine-specific spec.
func (sc *ServiceConfig) Checkout(ctx context.Context) error {
	err := Checkout(ctx, sc)
	if err != nil {
		return err
	}
	if sc.Logger != nil && strings.TrimSpace(sc.Logger.LogFile) != "" {
		if baseDir := GetBaseDirContext(ctx); baseDir != "" {
			if _, perr := ResolvePathInWorkspace(baseDir, sc.Logger.LogFile); perr != nil {
				return fmt.Errorf("service logger.logFile %q: %w", sc.Logger.LogFile, perr)
			}
		}
	}
	if err := validateTransports(sc.EffectiveTransports()); err != nil {
		return err
	}
	switch eng := sc.EffectiveEngine(); eng {
	case EngineForward:
		_, err := sc.DecodeForwardConfig()
		return err
	case EngineProxy:
		if _, err := sc.DecodeProxyConfig(); err != nil {
			return err
		}
		if sc.Enable {
			if fn := lookupServiceValidator(EngineProxy); fn != nil {
				if err := fn(sc.EffectiveInstanceID(), GetBaseDirContext(ctx), sc.Routing, nil); err != nil {
					return err
				}
			}
		}
		return nil
	case EngineXray:
		return sc.checkoutXray(ctx)
	default:
		return fmt.Errorf("unsupported service engine %q (expected %q, %q, or %q)", eng, EngineXray, EngineForward, EngineProxy)
	}
}

func decodeMapToStruct(src any, dst any) error {
	bs, err := json.Marshal(src)
	if err != nil {
		return err
	}
	return json.Unmarshal(bs, dst)
}

type baseDirContextKey struct{}

// SetBaseDirContext stores the base directory for relative config paths.
func SetBaseDirContext(ctx context.Context, dir string) context.Context {
	return context.WithValue(ctx, baseDirContextKey{}, dir)
}

// GetBaseDirContext returns the base directory for relative config paths.
func GetBaseDirContext(ctx context.Context) string {
	v := ctx.Value(baseDirContextKey{})
	if v == nil {
		return ""
	}
	return v.(string)
}
