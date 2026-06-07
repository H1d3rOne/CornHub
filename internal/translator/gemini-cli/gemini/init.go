package gemini

import (
	. "github.com/H1d3rOne/CornHub/v7/internal/constant"
	"github.com/H1d3rOne/CornHub/v7/internal/interfaces"
	"github.com/H1d3rOne/CornHub/v7/internal/translator/translator"
)

func init() {
	translator.Register(
		Gemini,
		GeminiCLI,
		ConvertGeminiRequestToGeminiCLI,
		interfaces.TranslateResponse{
			Stream:     ConvertGeminiCliResponseToGemini,
			NonStream:  ConvertGeminiCliResponseToGeminiNonStream,
			TokenCount: GeminiTokenCount,
		},
	)
}
