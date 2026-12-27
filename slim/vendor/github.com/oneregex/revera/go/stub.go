// Package revera is a stand-in: DNSGuard's name lists do not use regular expressions.
package revera

import "github.com/jedisct1/dlog"

type Regexp struct{}

type Option struct{}

type Contract struct{}

func CaseInsensitive() Option { return Option{} }

func NoCaptures() Option { return Option{} }

// New returns an expression that never matches. An error would reject the whole list, stop the program and leave
// the phone without internet access because of one line that an earlier version accepted.
func New(expression string, _ ...Option) (*Regexp, error) {
	dlog.Warnf("Regular expressions are not supported by this build, ignoring [%s]", expression)
	return &Regexp{}, nil
}

func (*Regexp) MatchString(string) (bool, error) { return false, nil }

func (*Regexp) Contract(int) Contract { return Contract{} }

func (Contract) Steps() int64 { return 0 }
