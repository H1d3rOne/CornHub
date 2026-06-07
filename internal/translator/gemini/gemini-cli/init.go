package geminiCLI

import (
	. "github.com/H1d3rOne/CornHub/v7/internal/constant"
	"github.com/H1d3rOne/CornHub/v7/internal/interfaces"
	"github.com/H1d3rOne/CornHub/v7/internal/translator/translator"
)

func init() {
	translator.Register(
		GeminiCLI,
		Gemini,
		ConvertGeminiCLIRequestToGemini,
		interfaces.TranslateResponse{
			Stream:     ConvertGeminiResponseToGeminiCLI,
			NonStream:  ConvertGeminiResponseToGeminiCLINonStream,
			TokenCount: GeminiCLITokenCount,
		},
	)
}
