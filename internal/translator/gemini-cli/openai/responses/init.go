package responses

import (
	. "github.com/H1d3rOne/CornHub/v7/internal/constant"
	"github.com/H1d3rOne/CornHub/v7/internal/interfaces"
	"github.com/H1d3rOne/CornHub/v7/internal/translator/translator"
)

func init() {
	translator.Register(
		OpenaiResponse,
		GeminiCLI,
		ConvertOpenAIResponsesRequestToGeminiCLI,
		interfaces.TranslateResponse{
			Stream:    ConvertGeminiCLIResponseToOpenAIResponses,
			NonStream: ConvertGeminiCLIResponseToOpenAIResponsesNonStream,
		},
	)
}
