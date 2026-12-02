package authn

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/sync/semaphore"
	"golang.org/x/text/secure/precis"
)

var (
	ErrPassword = errors.New("password does not meet the password policy")
	ErrHash     = errors.New("invalid stored credential")
	ErrBusy     = errors.New("credential verification capacity reached")
)

type Cost struct {
	Memory, Passes uint32
	Lanes          uint8
}

var DefaultCost = Cost{Memory: 64 * 1024, Passes: 3, Lanes: 4}

func (c Cost) valid() bool {
	return c.Lanes >= 1 && c.Lanes <= 16 && c.Passes >= 1 && c.Passes <= 10 &&
		c.Memory >= max(8192, 8*uint32(c.Lanes)) && c.Memory <= 256*1024
}

type Passwords struct {
	cost     Cost
	maxBytes int
	slots    chan struct{}
	dummy    string
	memory   *semaphore.Weighted
}

func NewPasswords(cost Cost, maxBytes, concurrency int) (*Passwords, error) {
	if !cost.valid() || maxBytes < 256 || maxBytes > 4096 || concurrency < 1 || concurrency > 64 ||
		uint64(cost.Memory)*uint64(concurrency) > 512*1024 {
		return nil, errors.New("invalid password configuration")
	}
	p := &Passwords{cost: cost, maxBytes: maxBytes, slots: make(chan struct{}, concurrency), memory: semaphore.NewWeighted(512 * 1024)}
	var random [32]byte
	rand.Read(random[:])
	var err error
	p.dummy, err = p.hash(context.Background(), base64.RawStdEncoding.EncodeToString(random[:]), cost)
	return p, err
}

func (p *Passwords) Prepare(raw string) (string, error) {
	if raw == "" || !utf8.ValidString(raw) || len(raw) > p.maxBytes*4 {
		return "", ErrPassword
	}
	prepared, err := precis.OpaqueString.String(raw)
	if err != nil || len(prepared) == 0 || len(prepared) > p.maxBytes {
		return "", ErrPassword
	}
	return prepared, nil
}

func (p *Passwords) validate(raw string) (string, error) {
	password, err := p.Prepare(raw)
	if err != nil || utf8.RuneCountInString(password) < 15 {
		return "", ErrPassword
	}
	return password, nil
}

func (p *Passwords) Validate(raw string) error {
	_, err := p.validate(raw)
	return err
}

func (p *Passwords) Hash(ctx context.Context, raw string) (string, error) {
	password, err := p.validate(raw)
	if err != nil {
		return "", err
	}
	return p.hash(ctx, password, p.cost)
}

func (p *Passwords) hash(ctx context.Context, prepared string, cost Cost) (string, error) {
	var salt [16]byte
	rand.Read(salt[:])
	key, err := p.derive(ctx, prepared, salt[:], cost)
	if err != nil {
		return "", err
	}
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", cost.Memory, cost.Passes, cost.Lanes,
		b64.EncodeToString(salt[:]), b64.EncodeToString(key)), nil
}

func (p *Passwords) derive(ctx context.Context, prepared string, salt []byte, cost Cost) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		return nil, ErrBusy
	}
	if !p.memory.TryAcquire(int64(cost.Memory)) {
		return nil, ErrBusy
	}
	defer p.memory.Release(int64(cost.Memory))
	return argon2.IDKey([]byte(prepared), salt, cost.Passes, cost.Memory, cost.Lanes, 32), nil
}

func decodeHash(phc string) (Cost, []byte, []byte, error) {
	var c Cost
	parts := strings.Split(phc, "$")
	if len(phc) > 256 || len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return c, nil, nil, ErrHash
	}
	if n, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &c.Memory, &c.Passes, &c.Lanes); err != nil || n != 3 || !c.valid() ||
		parts[3] != fmt.Sprintf("m=%d,t=%d,p=%d", c.Memory, c.Passes, c.Lanes) {
		return c, nil, nil, ErrHash
	}
	b64 := base64.RawStdEncoding.Strict()
	salt, err := b64.DecodeString(parts[4])
	if err != nil || len(salt) < 16 || len(salt) > 64 {
		return c, nil, nil, ErrHash
	}
	key, err := b64.DecodeString(parts[5])
	if err != nil || len(key) != 32 {
		return c, nil, nil, ErrHash
	}
	return c, salt, key, nil
}

// Verify receives a prepared password. A blank credential runs the dummy verification.
func (p *Passwords) Verify(ctx context.Context, prepared, phc string) (valid bool, replacement string, err error) {
	missing := phc == ""
	if missing {
		phc = p.dummy
	}
	cost, salt, want, err := decodeHash(phc)
	if err != nil {
		return false, "", err
	}
	got, err := p.derive(ctx, prepared, salt, cost)
	if err != nil {
		return false, "", err
	}
	if subtle.ConstantTimeCompare(want, got) != 1 || missing {
		return false, "", nil
	}
	upgraded := Cost{Memory: max(cost.Memory, p.cost.Memory), Passes: max(cost.Passes, p.cost.Passes), Lanes: max(cost.Lanes, p.cost.Lanes)}
	if upgraded != cost {
		replacement, err = p.hash(ctx, prepared, upgraded)
	}
	return true, replacement, err
}
