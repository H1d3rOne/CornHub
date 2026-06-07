package claude

import (
	. "github.com/H1d3rOne/CornHub/v7/internal/constant"
	"github.com/H1d3rOne/CornHub/v7/internal/interfaces"
	"github.com/H1d3rOne/CornHub/v7/internal/translator/translator"
)

func init() {
	translator.Register(
		Claude,
		Antigravity,
		ConvertClaudeRequestToAntigravity,
		interfaces.TranslateResponse{
			Stream:     ConvertAntigravityResponseToClaude,
			NonStream:  ConvertAntigravityResponseToClaudeNonStream,
			TokenCount: ClaudeTokenCount,
		},
	)
}
