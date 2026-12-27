package parse

import (
	"fmt"
	"strings"
	"time"

	"github.com/IzomSoftware/Kopler/constants"
)

func ValidEmail(str string) bool {
	return constants.EmailRegex.MatchString(str)
}

func ValidUsername(str string) bool {
	return len(str) >= 3 && len(str) <= 30 && constants.UsernameRegex.MatchString(str)
}

func Slug(str string) string {
	str = constants.SlugReplacer.Replace(strings.ToLower(strings.TrimSpace(str)))
	for strings.Contains(str, "--") {
		str = strings.ReplaceAll(str, "--", "-")
	}
	return str
}

func Unique(base string, exclude map[string]bool, exists func(string) bool) (string, error) {
	str := base
	for attempt := 0; attempt < 3; attempt++ {
		if !exclude[str] && !exists(str) {
			return str, nil
		}
		str = fmt.Sprintf("%s-%d", base, time.Now().UnixNano())
	}
	return "", constants.ErrUniqueGenerationFailed
}

func PrefixMatch(urlPath, prefix string) bool {
	if !strings.HasPrefix(urlPath, prefix) {
		return false
	}
	if len(urlPath) == len(prefix) || strings.HasSuffix(prefix, "/") {
		return true
	}
	return urlPath[len(prefix)] == '/'
}
