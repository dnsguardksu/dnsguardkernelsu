// Package idna is a stand-in: it is only asked about the host names of the DoH servers, which are ASCII.
package idna

import "errors"

type Profile struct{}

var Lookup = &Profile{}

func (*Profile) ToASCII(s string) (string, error) {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return "", errors.New("internationalized names are not supported by this build")
		}
	}
	return s, nil
}
