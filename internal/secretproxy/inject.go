package secretproxy

import (
	"encoding/base64"
	"fmt"
	"strings"
	"text/template"
	"text/template/parse"
)

// injectData is the only value exposed to inject templates. Keeping the
// template functions minimal (basic and b64) and the data to .Secret avoids
// giving route configuration access to the environment or files.
type injectData struct {
	Secret string
}

var injectFuncs = template.FuncMap{
	// basic builds the standard Basic-auth credential, base64(username:secret).
	"basic": func(username, secret string) string {
		return base64.StdEncoding.EncodeToString([]byte(username + ":" + secret))
	},
	// b64 standard-base64-encodes the value.
	"b64": func(value string) string {
		return base64.StdEncoding.EncodeToString([]byte(value))
	},
}

const legacySecretPlaceholder = "{secret}"

// compileInjectTemplate parses an inject format. The legacy {secret}
// placeholder is rewritten to {{ .Secret }} so existing configurations keep
// working. The format must reference .Secret and cannot contain CR/LF/NUL.
func compileInjectTemplate(format string) (*template.Template, error) {
	if strings.ContainsAny(format, "\r\n\x00") {
		return nil, fmt.Errorf("inject format must be one line")
	}
	normalized := strings.ReplaceAll(format, legacySecretPlaceholder, "{{ .Secret }}")
	tmpl, err := template.New("inject").Funcs(injectFuncs).Option("missingkey=error").Parse(normalized)
	if err != nil {
		return nil, fmt.Errorf("invalid inject format template: %w", err)
	}
	if !templateReferencesSecret(tmpl) {
		return nil, fmt.Errorf("inject format must reference .Secret")
	}
	return tmpl, nil
}

// Render evaluates the inject template with the decrypted secret and rejects
// results containing header-breaking characters. Errors never include the
// secret or the rendered value.
func (in Inject) Render(secret string) (string, error) {
	if in.tmpl == nil {
		return "", fmt.Errorf("inject template is not configured")
	}
	var out strings.Builder
	if err := in.tmpl.Execute(&out, injectData{Secret: secret}); err != nil {
		return "", fmt.Errorf("evaluate inject template: %w", err)
	}
	rendered := out.String()
	if strings.ContainsAny(rendered, "\r\n\x00") {
		return "", fmt.Errorf("inject result contains forbidden control characters")
	}
	return rendered, nil
}

func templateReferencesSecret(tmpl *template.Template) bool {
	if tmpl == nil || tmpl.Tree == nil {
		return false
	}
	return nodeReferencesSecret(tmpl.Root)
}

// nodeReferencesSecret checks the parsed template for an actual .Secret field
// node, so a literal ".Secret" in text or a quoted string does not satisfy
// validation.
func nodeReferencesSecret(node parse.Node) bool {
	switch n := node.(type) {
	case *parse.ListNode:
		return listReferencesSecret(n)
	case *parse.ActionNode:
		return actionReferencesSecret(n)
	case *parse.PipeNode:
		return pipeReferencesSecret(n)
	case *parse.CommandNode:
		return commandReferencesSecret(n)
	case *parse.FieldNode:
		return fieldReferencesSecret(n)
	case *parse.ChainNode:
		return chainReferencesSecret(n)
	case *parse.IfNode:
		return ifReferencesSecret(n)
	case *parse.RangeNode:
		return rangeReferencesSecret(n)
	case *parse.WithNode:
		return withReferencesSecret(n)
	case *parse.TemplateNode:
		return templateNodeReferencesSecret(n)
	}
	return false
}

func listReferencesSecret(n *parse.ListNode) bool {
	if n == nil {
		return false
	}
	for _, child := range n.Nodes {
		if nodeReferencesSecret(child) {
			return true
		}
	}
	return false
}

func actionReferencesSecret(n *parse.ActionNode) bool {
	return n != nil && pipeReferencesSecret(n.Pipe)
}

func commandReferencesSecret(n *parse.CommandNode) bool {
	if n == nil {
		return false
	}
	for _, arg := range n.Args {
		if nodeReferencesSecret(arg) {
			return true
		}
	}
	return false
}

func fieldReferencesSecret(n *parse.FieldNode) bool {
	return n != nil && len(n.Ident) == 1 && n.Ident[0] == "Secret"
}

func chainReferencesSecret(n *parse.ChainNode) bool {
	return n != nil && nodeReferencesSecret(n.Node)
}

func ifReferencesSecret(n *parse.IfNode) bool {
	return n != nil && branchReferencesSecret(n.BranchNode)
}

func rangeReferencesSecret(n *parse.RangeNode) bool {
	return n != nil && branchReferencesSecret(n.BranchNode)
}

func withReferencesSecret(n *parse.WithNode) bool {
	return n != nil && branchReferencesSecret(n.BranchNode)
}

func templateNodeReferencesSecret(n *parse.TemplateNode) bool {
	return n != nil && pipeReferencesSecret(n.Pipe)
}

func pipeReferencesSecret(pipe *parse.PipeNode) bool {
	if pipe == nil {
		return false
	}
	for _, cmd := range pipe.Cmds {
		if nodeReferencesSecret(cmd) {
			return true
		}
	}
	for _, decl := range pipe.Decl {
		if nodeReferencesSecret(decl) {
			return true
		}
	}
	return false
}

func branchReferencesSecret(branch parse.BranchNode) bool {
	return pipeReferencesSecret(branch.Pipe) ||
		nodeReferencesSecret(branch.List) ||
		nodeReferencesSecret(branch.ElseList)
}
