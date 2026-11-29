package postgresstore

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestIsDuplicatePublicEndpointError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "matching unique index",
			err:  &pgconn.PgError{Code: "23505", ConstraintName: "registrations_network_public_endpoint_unique"},
			want: true,
		},
		{
			name: "different unique index",
			err:  &pgconn.PgError{Code: "23505", ConstraintName: "registrations_network_public_key_key"},
		},
		{
			name: "different database error",
			err:  &pgconn.PgError{Code: "23503", ConstraintName: "registrations_network_public_endpoint_unique"},
		},
		{name: "not a PostgreSQL error", err: errors.New("database unavailable")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := isDuplicatePublicEndpointError(test.err); got != test.want {
				t.Fatalf("isDuplicatePublicEndpointError() = %t, want %t", got, test.want)
			}
		})
	}
}
