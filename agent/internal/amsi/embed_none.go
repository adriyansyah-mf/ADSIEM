//go:build !(windows && amsidll)

package amsi

// ProviderDLL is empty in a build without the provider (-tags amsidll): the
// policy then reports the provider as unavailable.
var ProviderDLL []byte
