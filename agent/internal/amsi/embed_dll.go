//go:build windows && amsidll

package amsi

import _ "embed"

// ProviderDLL is siem_amsi.dll, built by provider/build.sh before
// go build -tags amsidll (packaging/build-windows.sh, build-msi.ps1).
//
//go:embed provider/siem_amsi.dll
var ProviderDLL []byte
