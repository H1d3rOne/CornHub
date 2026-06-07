package staticassets

import _ "embed"

// ManagementHTML is the bundled management control panel page.
//
//go:embed management.html
var ManagementHTML []byte
