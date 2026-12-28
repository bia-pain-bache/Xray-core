package desync

import "bytes"

// outOfBandPrefix returns the real prefix through offset with its last byte replaced by the
// out-of-band byte. The original byte is sent normally at the start of the remaining data.
func outOfBandPrefix(real []byte, offset int) []byte {
	prefix := bytes.Clone(real[:offset+1])
	prefix[offset] = oobData
	return prefix
}
