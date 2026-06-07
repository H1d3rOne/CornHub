// Package synthesizer provides auth synthesis strategies for the watcher package.
// It implements the Strategy pattern for config-driven auth sources.
package synthesizer

import (
	coreauth "github.com/H1d3rOne/CornHub/v7/sdk/cornhub/auth"
)

// AuthSynthesizer defines the interface for generating Auth entries from various sources.
type AuthSynthesizer interface {
	// Synthesize generates Auth entries from the given context.
	// Returns a slice of Auth pointers and any error encountered.
	Synthesize(ctx *SynthesisContext) ([]*coreauth.Auth, error)
}
