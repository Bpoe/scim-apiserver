package scim

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

const maxFilterLength = 4096

var badFilter = errors.New("invalid filter expression")

type filterExpr struct {
	Resource, Op, Kind string
	Path               []string
	Many               []bool
	CaseExact          bool
	Value              any
	Left, Right        *filterExpr
}

type filterToken struct {
	text   string
	quoted bool
}

func filterTokens(raw string) ([]filterToken, error) {
	if len(raw) > maxFilterLength || strings.ContainsRune(raw, 0) {
		return nil, badFilter
	}
	var tokens []filterToken
	for i := 0; i < len(raw); {
		start := i
		switch raw[i] {
		case ' ', '\n', '\t', '\r':
			i++
			continue
		case '(', ')', '[', ']':
			i++
		case '"':
			i++
			for i < len(raw) && raw[i] != '"' {
				if raw[i] == '\\' {
					i++
				}
				i++
			}
			if i >= len(raw) {
				return nil, badFilter
			}
			i++
			tokens = append(tokens, filterToken{text: raw[start:i], quoted: true})
			continue
		default:
			for i < len(raw) && !strings.ContainsRune(" \t\r\n()[]\"", rune(raw[i])) {
				i++
			}
		}
		tokens = append(tokens, filterToken{text: raw[start:i]})
	}
	if len(tokens) > 256 {
		return nil, badFilter
	}
	return tokens, nil
}

type filterParser struct {
	tokens []filterToken
	pos    int
}

func (p *filterParser) pop() filterToken {
	if p.pos == len(p.tokens) {
		return filterToken{}
	}
	t := p.tokens[p.pos]
	p.pos++
	return t
}

func (p *filterParser) take(want string) bool {
	if p.pos < len(p.tokens) && !p.tokens[p.pos].quoted && strings.EqualFold(p.tokens[p.pos].text, want) {
		p.pos++
		return true
	}
	return false
}

func parseFilter(s schema, raw string) (*filterExpr, error) {
	tokens, err := filterTokens(raw)
	if err != nil {
		return nil, err
	}
	p := filterParser{tokens: tokens}
	expr, err := p.expression(s, 0)
	if err != nil || p.pos != len(tokens) {
		return nil, badFilter
	}
	return expr, nil
}

func (p *filterParser) expression(s schema, depth int) (*filterExpr, error) {
	left, err := p.conjunction(s, depth)
	for err == nil && p.take("or") {
		var right *filterExpr
		right, err = p.conjunction(s, depth)
		left = &filterExpr{Op: "or", Left: left, Right: right}
	}
	return left, err
}

func (p *filterParser) conjunction(s schema, depth int) (*filterExpr, error) {
	left, err := p.atom(s, depth)
	for err == nil && p.take("and") {
		var right *filterExpr
		right, err = p.atom(s, depth)
		left = &filterExpr{Op: "and", Left: left, Right: right}
	}
	return left, err
}

func (p *filterParser) atom(s schema, depth int) (*filterExpr, error) {
	if depth > 16 {
		return nil, badFilter
	}
	not := p.take("not")
	if p.take("(") {
		expr, err := p.expression(s, depth+1)
		if err != nil || !p.take(")") {
			return nil, badFilter
		}
		if not {
			expr = &filterExpr{Op: "not", Left: expr}
		}
		return expr, nil
	}
	if not {
		return nil, badFilter
	}
	name := p.pop()
	var resource string
	if s.id == "" && s.extension != "" {
		for _, candidate := range []schema{userSchema, groupSchema} {
			prefix := candidate.id + ":"
			if len(name.text) > len(prefix) && strings.EqualFold(name.text[:len(prefix)], prefix) {
				s, resource = candidate, candidate.name
				break
			}
		}
	}
	path, ok := s.resolve(name.text)
	if name.quoted || !ok {
		return nil, badFilter
	}
	expr, err := p.comparison(path, depth)
	if err == nil {
		expr.Resource = resource
	}
	return expr, err
}

func (p *filterParser) comparison(path []attribute, depth int) (*filterExpr, error) {
	a := path[len(path)-1]
	if a.Returned == "never" {
		return nil, badFilter
	}
	expr := &filterExpr{Kind: a.Type, CaseExact: a.CaseExact}
	for _, part := range path {
		expr.Path = append(expr.Path, part.Name)
		expr.Many = append(expr.Many, part.Multi)
	}
	if p.take("[") {
		if !a.Multi || a.Type != "complex" {
			return nil, badFilter
		}
		sub, err := p.expression(schema{attrs: a.Sub}, depth+1)
		if err != nil || !p.take("]") {
			return nil, badFilter
		}
		expr.Op, expr.Left = "value", sub
		return expr, nil
	}
	op := p.pop()
	expr.Op = strings.ToLower(op.text)
	if op.quoted {
		return nil, badFilter
	}
	if expr.Op == "pr" {
		return expr, nil
	}
	switch expr.Op {
	case "eq", "ne":
		if a.Type == "complex" {
			return nil, badFilter
		}
	case "sw", "ew", "co":
		if a.Type != "string" && a.Type != "reference" {
			return nil, badFilter
		}
	case "ge", "gt", "le", "lt":
		if a.Type != "string" && a.Type != "dateTime" && a.Type != "reference" {
			return nil, badFilter
		}
	default:
		return nil, badFilter
	}
	raw := p.pop()
	if err := json.Unmarshal([]byte(raw.text), &expr.Value); err != nil {
		return nil, badFilter
	}
	if expr.Value == nil {
		if expr.Op != "eq" && expr.Op != "ne" {
			return nil, badFilter
		}
		return expr, nil
	}
	switch a.Type {
	case "boolean":
		if _, ok := expr.Value.(bool); !ok {
			return nil, badFilter
		}
	case "dateTime":
		value, ok := expr.Value.(string)
		parsed, err := time.Parse(time.RFC3339Nano, value)
		if !ok || err != nil {
			return nil, badFilter
		}
		expr.Value = parsed
	default:
		value, ok := expr.Value.(string)
		if !ok || !normalizedString(value) {
			return nil, badFilter
		}
		if a.Name == "userName" {
			expr.Value = authn.LoginComparison(value)
		}
	}
	return expr, nil
}

func valuesAt(doc document, path []string, many []bool) []any {
	value := doc[path[0]]
	values, ok := value.([]any)
	if !ok && !many[0] {
		values = []any{value}
	}
	if len(path) == 1 {
		return values
	}
	var result []any
	for _, v := range values {
		child, _ := bodyObject(v)
		result = append(result, valuesAt(child, path[1:], many[1:])...)
	}
	return result
}

func matches(f *filterExpr, doc document) bool {
	switch f.Op {
	case "and":
		return matches(f.Left, doc) && matches(f.Right, doc)
	case "or":
		return matches(f.Left, doc) || matches(f.Right, doc)
	case "not":
		return !matches(f.Left, doc)
	}
	for _, value := range valuesAt(doc, f.Path, f.Many) {
		if f.Op == "value" {
			if sub, ok := bodyObject(value); ok && matches(f.Left, sub) {
				return true
			}
			continue
		}
		if compare(f, value) {
			return true
		}
	}
	return false
}

func compare(f *filterExpr, value any) bool {
	if f.Op == "pr" {
		if obj, ok := bodyObject(value); ok {
			return len(obj) != 0
		}
		return value != nil && value != ""
	}
	if f.Value == nil {
		return f.Op == "eq" && value == nil || f.Op == "ne" && value != nil
	}
	if value == nil {
		return false
	}
	switch want := f.Value.(type) {
	case bool:
		return f.Op == "eq" && want == value || f.Op == "ne" && want != value
	case time.Time:
		raw, ok := value.(string)
		if !ok {
			return false
		}
		got, err := time.Parse(time.RFC3339Nano, raw)
		return err == nil && ordered(f.Op, got.Compare(want))
	case string:
		got, ok := value.(string)
		if !ok {
			return false
		}
		if !f.CaseExact {
			lower := cases.Lower(language.Und)
			got, want = lower.String(got), lower.String(want)
		}
		switch f.Op {
		case "co":
			return strings.Contains(got, want)
		case "sw":
			return strings.HasPrefix(got, want)
		case "ew":
			return strings.HasSuffix(got, want)
		default:
			return ordered(f.Op, strings.Compare(got, want))
		}
	}
	return false
}

func ordered(op string, compare int) bool {
	switch op {
	case "eq":
		return compare == 0
	case "ne":
		return compare != 0
	case "gt":
		return compare > 0
	case "ge":
		return compare >= 0
	case "lt":
		return compare < 0
	case "le":
		return compare <= 0
	}
	return false
}
