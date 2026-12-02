package audit

import (
	"context"

	"github.com/google/uuid"
)

type Event struct {
	Actor, Tenant, Target uuid.UUID
	Action, TargetType    string
	Success               bool
}

type Recorder interface {
	Record(context.Context, Event) error
}

type requestKey struct{}

func WithRequestID(ctx context.Context, id uuid.UUID) context.Context {
	return context.WithValue(ctx, requestKey{}, id)
}

func RequestID(ctx context.Context) uuid.UUID {
	id, _ := ctx.Value(requestKey{}).(uuid.UUID)
	return id
}
