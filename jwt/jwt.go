package jwt

import (
	"net/http"
	"time"

	"github.com/IzomSoftware/Kopler/constants"
	"github.com/IzomSoftware/Kopler/random"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

type RevokedChecker interface {
	Revoked(jti string) (bool, error)
	Revoke(jti string, ttl time.Duration) error
}

type JWTPair struct {
	AccessJWT  string    `json:"access_jwt"`
	RefreshJWT string    `json:"refresh_jwt"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type JWTClaims struct {
	Uuid      string `json:"uuid"`
	Username  string `json:"username"`
	TokenType string `json:"token_type"`
	JTI       string `json:"jti"`
	jwt.RegisteredClaims
}

type Manager struct {
	httpOnly           bool
	secureCookies      bool
	secret             string
	domain             string
	issuer             string
	CookieName         string
	RefreshCookieName  string
	accessTokenExpiry  time.Duration
	refreshTokenExpiry time.Duration
	sameSite           http.SameSite
	checker            RevokedChecker
}

func NewJWTManager(httpOnly bool, sameSite http.SameSite, secureCookies bool, secret string, domain string, issuer string, cookieName string, refreshCookieName string, accessExpiry time.Duration, refreshExpiry time.Duration) (*Manager, error) {
	if secret == "" {
		return nil, constants.ErrEmptyJWTSecret
	}
	return &Manager{
		httpOnly:           httpOnly,
		sameSite:           sameSite,
		secureCookies:      secureCookies,
		secret:             secret,
		domain:             domain,
		issuer:             issuer,
		CookieName:         cookieName,
		RefreshCookieName:  refreshCookieName,
		accessTokenExpiry:  accessExpiry,
		refreshTokenExpiry: refreshExpiry,
	}, nil
}

func (J *Manager) GenerateJWTPair(uuid string, username string) (*JWTPair, error) {
	currentTime := time.Now()
	accessExpiry := currentTime.Add(J.accessTokenExpiry)

	claims := JWTClaims{
		Uuid:      uuid,
		Username:  username,
		TokenType: "access",
		JTI:       random.GenerateUUID(),
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(currentTime),
			ExpiresAt: jwt.NewNumericDate(accessExpiry),
			Issuer:    J.issuer,
		},
	}

	accessJWT := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	accessStr, err := accessJWT.SignedString([]byte(J.secret))
	if err != nil {
		return nil, err
	}

	claims = JWTClaims{
		Uuid:      uuid,
		Username:  username,
		TokenType: "refresh",
		JTI:       random.GenerateUUID(),
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(currentTime),
			ExpiresAt: jwt.NewNumericDate(currentTime.Add(J.refreshTokenExpiry)),
			Issuer:    J.issuer,
		},
	}
	refreshJWT := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	refreshStr, err := refreshJWT.SignedString([]byte(J.secret))
	if err != nil {
		return nil, err
	}

	return &JWTPair{
		AccessJWT:  accessStr,
		RefreshJWT: refreshStr,
		ExpiresAt:  accessExpiry,
	}, nil
}

func (J *Manager) ValidateJWTSigningMethod(token *jwt.Token) (any, error) {
	if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
		return nil, constants.ErrInvalidSigning
	}
	return []byte(J.secret), nil
}

func (J *Manager) ValidateJWT(jwtStr string, tokenType string) (*JWTClaims, error) {
	token, err := jwt.ParseWithClaims(jwtStr, &JWTClaims{}, J.ValidateJWTSigningMethod, jwt.WithIssuer(J.issuer))
	if err != nil {
		return nil, err
	}

	claims, ok := token.Claims.(*JWTClaims)
	if !ok || !token.Valid {
		return nil, constants.ErrInvalidToken
	}

	if claims.TokenType != tokenType {
		return nil, constants.ErrInvalidTokenType
	}

	checked, err := J.checker.Revoked(claims.JTI)
	if err != nil {
		return nil, err
	}
	if J.checker != nil && claims.JTI != "" && checked {
		return nil, constants.ErrRevoked
	}

	return claims, nil
}

func (J *Manager) RefreshToken(refreshStr string) (*JWTPair, error) {
	claims, err := J.ValidateJWT(refreshStr, "refresh")
	if err != nil {
		return nil, err
	}

	pair, err := J.GenerateJWTPair(claims.Uuid, claims.Username)
	if err != nil {
		return nil, err
	}

	if J.checker == nil {
		return pair, nil
	}
	return pair, J.checker.Revoke(claims.JTI, J.refreshTokenExpiry)
}

func (J *Manager) SetCookie(c *gin.Context, name string, value string, maxAge int) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Domain:   J.domain,
		MaxAge:   maxAge,
		Secure:   J.secureCookies,
		HttpOnly: J.httpOnly,
		SameSite: J.sameSite,
	})
}

func (J *Manager) SetRevokedChecker(checker RevokedChecker) {
	J.checker = checker
}

func (J *Manager) SetAuthCookies(c *gin.Context, pair *JWTPair, maxAge int) {
	J.SetCookie(c, J.CookieName, pair.AccessJWT, maxAge)
	J.SetCookie(c, J.RefreshCookieName, pair.RefreshJWT, int(J.refreshTokenExpiry.Seconds()))
}

func (J *Manager) ClearAuthCookies(c *gin.Context) {
	J.SetCookie(c, J.CookieName, "", -1)
	J.SetCookie(c, J.RefreshCookieName, "", -1)
}

func (J *Manager) GetAuthCookie(c *gin.Context) string {
	cookie, _ := c.Cookie(J.CookieName)
	return cookie
}

func (J *Manager) GetRefreshCookie(c *gin.Context) string {
	cookie, _ := c.Cookie(J.RefreshCookieName)
	return cookie
}

func (J *Manager) RefreshTokenExpiry() time.Duration {
	return J.refreshTokenExpiry
}

func (J *Manager) GetUUID(c *gin.Context) string {
	if token := J.GetAuthCookie(c); token != "" {
		if claims, err := J.ValidateJWT(token, "access"); err == nil {
			return claims.Uuid
		}
	}
	return ""
}

func (J *Manager) RefreshSession(c *gin.Context) (*JWTPair, *JWTClaims, bool) {
	refreshToken := J.GetRefreshCookie(c)
	if refreshToken == "" {
		return nil, nil, false
	}
	claims, err := J.ValidateJWT(refreshToken, "refresh")
	if err != nil {
		return nil, nil, false
	}
	pair, err := J.GenerateJWTPair(claims.Uuid, claims.Username)
	if err != nil {
		return nil, nil, false
	}

	if J.checker != nil {
		J.checker.Revoke(claims.JTI, J.refreshTokenExpiry)
	}
	return pair, claims, true
}

func (J *Manager) SessionMaxAge() int {
	return int(J.refreshTokenExpiry.Seconds())
}

func (J *Manager) SetMarkerCookie(c *gin.Context, name string, maxAge int, httpOnly bool) {
	c.SetCookie(name, "1", maxAge, "/", J.domain, J.secureCookies, httpOnly)
}

func (J *Manager) ClearAllAuthCookies(c *gin.Context, extra ...string) {
	J.ClearAuthCookies(c)
	for _, name := range extra {
		c.SetCookie(name, "", -1, "/", J.domain, J.secureCookies, J.httpOnly)
	}
}

func (J *Manager) Revoke(jti string) error {
	if J.checker == nil {
		return nil
	}
	return J.checker.Revoke(jti, J.refreshTokenExpiry)
}
