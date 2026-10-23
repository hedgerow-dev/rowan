// Helpers in another file of the package, called from helpers.go.
package cases

import "regexp"

var libNameRE = regexp.MustCompile(`^[a-z]{1,20}$`)

func libValidName(name string) bool {
	if libNameRE.MatchString(name) {
		return true
	}
	return false
}

func libUnchecked(name string) bool {
	libNameRE.MatchString(name)
	return true
}
