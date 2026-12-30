package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v4"

	"github.com/peakedshout/Nexxara-core/cmd/nexxara/internal/fsutil"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
)

// setYAMLNodeScalar sets a scalar field inside a yaml.DocumentNode mapping tree while preserving
// surrounding comments, untouched fields, and formatting.
func setYAMLNodeScalar(doc *yaml.Node, path []string, value any) error {
	if doc == nil || len(path) == 0 {
		return fmt.Errorf("invalid yaml path")
	}
	if doc.Kind == 0 {
		doc.Kind = yaml.DocumentNode
		doc.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	cur := doc
	if cur.Kind == yaml.DocumentNode {
		if len(cur.Content) == 0 {
			cur.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
		}
		cur = cur.Content[0]
	}
	if cur.Kind != yaml.MappingNode {
		return fmt.Errorf("root YAML node is not a mapping")
	}

	for i := 0; i < len(path)-1; i++ {
		key := path[i]
		var next *yaml.Node
		for j := 0; j+1 < len(cur.Content); j += 2 {
			if cur.Content[j].Value == key {
				next = cur.Content[j+1]
				break
			}
		}
		if next == nil || next.Kind != yaml.MappingNode {
			next = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			replaced := false
			for j := 0; j+1 < len(cur.Content); j += 2 {
				if cur.Content[j].Value == key {
					cur.Content[j+1] = next
					replaced = true
					break
				}
			}
			if !replaced {
				cur.Content = append(cur.Content,
					&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
					next,
				)
			}
		}
		cur = next
	}

	leafKey := path[len(path)-1]
	valNode := makeScalarYAMLNode(value)
	for j := 0; j+1 < len(cur.Content); j += 2 {
		if cur.Content[j].Value == leafKey {
			valNode.LineComment = cur.Content[j+1].LineComment
			valNode.HeadComment = cur.Content[j+1].HeadComment
			valNode.FootComment = cur.Content[j+1].FootComment
			cur.Content[j+1] = valNode
			return nil
		}
	}
	cur.Content = append(cur.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: leafKey},
		valNode,
	)
	return nil
}

func makeScalarYAMLNode(v any) *yaml.Node {
	switch x := v.(type) {
	case bool:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(x)}
	case int:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(x)}
	case uint8:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.FormatUint(uint64(x), 10)}
	case string:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: x}
	default:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: fmt.Sprint(x)}
	}
}

func encodeYAMLDoc(doc *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		_ = enc.Close()
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeFileWithBackup(path string, data []byte) (string, error) {
	owner := fsutil.CaptureOwner(path)
	bakPath := ""
	if orig, err := os.ReadFile(path); err == nil {
		bakPath = path + ".bak"
		if bErr := os.WriteFile(bakPath, orig, 0o600); bErr != nil {
			return "", fmt.Errorf("write backup %s: %w", bakPath, bErr)
		}
		fsutil.RestoreOwner(bakPath, owner)
	}
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return bakPath, err
	}
	fsutil.RestoreOwner(tmpPath, owner)
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return bakPath, err
	}
	fsutil.RestoreOwner(path, owner)
	return bakPath, nil
}

// resolveDefaultManagerConfigPath resolves a manager.yaml path from explicit flag/arg,
// falling back to ./manager.yaml and then the OS default service config path if present.
func resolveDefaultManagerConfigPath(explicit string, args []string) string {
	target := strings.TrimSpace(explicit)
	if target == "" && len(args) == 1 {
		target = strings.TrimSpace(args[0])
	}
	if target == "" {
		if _, err := os.Stat("manager.yaml"); err == nil {
			target = "manager.yaml"
		} else if sysPath := defaultSystemManagerConfigPath(); sysPath != "" {
			if _, err := os.Stat(sysPath); err == nil {
				target = sysPath
			}
		}
	}
	if target == "" {
		target = "manager.yaml"
	}
	if st, err := os.Stat(target); err == nil && st.IsDir() {
		target = filepath.Join(target, "manager.yaml")
	}
	return target
}

func promptSecretStorageFormat(askText func(string, string) string, tr func(string, string) string, raw string, isPassword bool) (string, error) {
	if isPassword {
		choice := askText(tr("Store format [1=argon2id (recommended), 2=bcrypt, 3=plaintext]", "存储格式 [1=argon2id 哈希(推荐), 2=bcrypt 哈希, 3=明文]"), "1")
		switch strings.ToLower(strings.TrimSpace(choice)) {
		case "2", "bcrypt":
			return pcrypto.HashSecret(pcrypto.SecretAlgoBcrypt, raw)
		case "3", "plain", "plaintext":
			if algo, _ := pcrypto.ParseSecretPrefix(raw); algo != pcrypto.SecretAlgoPlain {
				return pcrypto.HashSecret(pcrypto.SecretAlgoPlain, raw)
			}
			return raw, nil
		default:
			return pcrypto.HashSecret(pcrypto.SecretAlgoArgon2id, raw)
		}
	}
	choice := askText(tr("Store format [1=sha256 (recommended), 2=plaintext]", "存储格式 [1=sha256 哈希(推荐), 2=明文]"), "1")
	switch strings.ToLower(strings.TrimSpace(choice)) {
	case "2", "plain", "plaintext":
		if algo, _ := pcrypto.ParseSecretPrefix(raw); algo != pcrypto.SecretAlgoPlain {
			return pcrypto.HashSecret(pcrypto.SecretAlgoPlain, raw)
		}
		return raw, nil
	default:
		return pcrypto.HashSecret(pcrypto.SecretAlgoSHA256, raw)
	}
}

// maybePromptRestartActiveService checks whether mgrPath belongs to an active OS service
// and, if so, prompts the user to restart it immediately. Returns true if an active service
// prompt was shown and accepted (whether restart succeeded or failed).
func maybePromptRestartActiveService(out io.Writer, askYesNo func(string, bool) bool, zh bool, mgrPath string) bool {
	svcName, active := detectActiveManagedService(mgrPath)
	if !active {
		return false
	}
	tr := func(en, cn string) string {
		if zh {
			return cn
		}
		return en
	}
	if !askYesNo(fmt.Sprintf(
		tr("Service '%s' is running. Restart it now to apply changes?", "检测到系统服务 %s 正在运行，是否立即重启以使配置生效？"),
		svcName,
	), true) {
		return false
	}
	if err := restartManagedService(out, svcName); err != nil {
		fmt.Fprintf(out, "  %s: %v\n", tr("Restart failed", "重启失败"), err)
	} else {
		fmt.Fprintf(out, "%s %s\n", tr("Restarted service:", "已重启系统服务："), svcName)
	}
	return true
}
