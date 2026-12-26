package server

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/IzomSoftware/Kopler/configuration"
	"github.com/IzomSoftware/Kopler/constants"
	"github.com/IzomSoftware/Kopler/file"
	"github.com/IzomSoftware/Kopler/hashing"
	"github.com/IzomSoftware/Kopler/jwt"
	"github.com/IzomSoftware/Kopler/random"
	"github.com/IzomSoftware/Kopler/response"
	"github.com/IzomSoftware/Kopler/storage"
	"github.com/IzomSoftware/Kopler/storage/redis"
	"github.com/gin-gonic/gin"
)

var loginDummyHash = func() string {
	hashManager := hashing.NewHashManager(0)
	hash, _ := hashManager.GenerateHash("Kopler-login-dummy")
	return hash
}()

type Options struct {
	Cfg            *configuration.Config
	Store          *storage.Storage
	JWT            *jwt.Manager
	Response       *response.Manager
	InvalidHandler *gin.HandlerFunc
}

type Server struct {
	cfg            *configuration.Config
	store          *storage.Storage
	jwt            *jwt.Manager
	response       *response.Manager
	engine         *gin.Engine
	invalidHandler *gin.HandlerFunc
}

func NewServer(opts *Options) *Server {
	cfg := opts.Cfg

	if !cfg.Debug {
		gin.SetMode(gin.ReleaseMode)
	}

	engine := gin.New()
	engine.Use(gin.Recovery())

	if cfg.ReverseProxyMode.Enabled && !cfg.ReverseProxyMode.ReadHeaderExplicitly {
		var trustedProxies []string
		for _, ip := range cfg.ReverseProxyMode.IPList {
			trustedProxies = append(trustedProxies, ip)
		}
		engine.SetTrustedProxies(trustedProxies)
	}

	return &Server{
		cfg:    cfg,
		store:  opts.Store,
		jwt:    opts.JWT,
		engine: engine,
	}
}

func (S *Server) Use(handlerfuncs ...gin.HandlerFunc) {
	S.engine.Use(handlerfuncs...)
}

func (S *Server) RegisterRoutes(routes map[string]map[string]gin.HandlerFunc) {
	for method, paths := range routes {
		for path, handler := range paths {
			S.engine.Handle(method, path, handler)
		}
	}
}

func (S *Server) RegisterAuthRoutes(hashManager hashing.Manager, identifier string, secret string, query string, basePath string, config configuration.ReverseProxyMode) {
	response := S.response

	S.engine.POST(fmt.Sprintf("%s/login", basePath), func(c *gin.Context) {
		if c.PostForm(identifier) == "" || c.PostForm(secret) == "" {
			response.Abort(c, http.StatusBadRequest)
			return
		}
		key, val := c.PostForm(identifier), c.PostForm(secret)
		var hash string
		var userID string
		err := S.store.SQL.QueryRow(
			query, key,
		).Scan(&userID, &hash)
		if err != nil {
			hashManager.ValidateHash(loginDummyHash, val)
			response.AbortUnauthorized(c)
			return
		}
		if hashManager.ValidateHash(hash, val) != nil {
			response.AbortUnauthorized(c)
			return
		}
		pair, err := S.jwt.GenerateJWTPair(userID, key)
		if err != nil {
			response.AbortInternalError(c)
			return
		}
		S.jwt.SetAuthCookies(c, pair, S.cfg.Protections.JWTProtection.JWTExpiration)
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})
	S.engine.POST(fmt.Sprintf("%s/refresh", basePath), func(c *gin.Context) {
		refreshToken := S.jwt.GetRefreshCookie(c)
		if refreshToken == "" {
			refreshToken = c.PostForm("refresh_token")
		}
		pair, err := S.jwt.RefreshToken(refreshToken)
		if err != nil {
			response.AbortUnauthorized(c)
			return
		}
		S.jwt.SetAuthCookies(c, pair, S.cfg.Protections.JWTProtection.JWTExpiration)
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})
	if S.store != nil && S.store.Redis != nil {
		S.jwt.SetRevokedChecker(&redis.RedisRevokedChecker{Redis: S.store.Redis})
	}
	S.engine.POST(fmt.Sprintf("%s/logout", basePath), func(c *gin.Context) {
		if claims, exists := c.Get("claims"); exists {
			if jc, ok := claims.(*jwt.JWTClaims); ok {
				S.jwt.Revoke(jc.JTI)
			}
		}
		if refreshClaims, err := S.jwt.ValidateJWT(S.jwt.GetRefreshCookie(c), "refresh"); err == nil {
			S.jwt.Revoke(refreshClaims.JTI)
		}
		S.jwt.ClearAuthCookies(c)
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})
}
func (S *Server) RegisterFileUploadRoute(field string, path string, urlPrefix string, uploadDir string, allowedExtensions map[string]struct{}, maxSize int64, config configuration.ReverseProxyMode, middlewares ...gin.HandlerFunc) {
	response := S.response

	handler := func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxSize)
		uploadedFile, err := c.FormFile(field)
		if err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				response.Abort(c, http.StatusRequestEntityTooLarge)
				return
			}
			response.Abort(c, http.StatusBadRequest)
			return
		}
		if uploadedFile.Size > maxSize {
			response.Abort(c, http.StatusRequestEntityTooLarge)
			return
		}
		extension := file.GetFileExtension(uploadedFile.Filename)
		if _, ok := allowedExtensions[extension]; !ok {
			response.Abort(c, http.StatusUnsupportedMediaType)
			return
		}
		f, err := uploadedFile.Open()
		if err != nil {
			response.AbortInternalError(c)
			return
		}
		mime, err := file.DetectMime(f)
		f.Close()
		if err != nil {
			response.AbortInternalError(c)
			return
		}
		if _, ok := allowedExtensions[mime]; !ok {
			response.Abort(c, http.StatusUnsupportedMediaType)
			return
		}
		if err := os.MkdirAll(uploadDir, 0755); err != nil {
			response.AbortInternalError(c)
			return
		}
		fileName := fmt.Sprintf("%s%s", random.GenerateUUID(), extension)
		if err := c.SaveUploadedFile(uploadedFile, fmt.Sprintf("%s/%s", uploadDir, fileName)); err != nil {
			response.AbortInternalError(c)
			return
		}
		c.JSON(http.StatusOK, gin.H{"ok": true, "url": fmt.Sprintf("%s/%s", urlPrefix, fileName)})
	}
	S.engine.POST(path, append(middlewares, handler)...)
}

func (S *Server) GetRouteMethods(path string) map[string]struct{} {
	methods := make(map[string]struct{})
	for _, r := range S.engine.Routes() {
		if r.Path == path {
			methods[r.Method] = struct{}{}
		}
	}
	return methods
}

func (S *Server) RegisteredPaths(engine *gin.Engine) []string {
	routes := engine.Routes()
	out := make([]string, 0, len(routes))
	for _, r := range routes {
		out = append(out, r.Path)
	}
	return out
}

func (S *Server) RegisterRoute(method string, path string, handler gin.HandlerFunc) {
	S.engine.Handle(method, path, handler)

	if method == http.MethodGet {
		methods := S.GetRouteMethods(path)
		if _, ok := methods[http.MethodHead]; !ok {
			S.engine.HEAD(path, handler)
		}
	}
}

func (S *Server) LoadTemplates(path string) {
	S.engine.LoadHTMLGlob(path)
}

func (S *Server) LoadStatics(protection bool, basePath string, path string) error {
	if protection {
		if S.invalidHandler == nil {
			return constants.ErrInvalidHandlerNil
		}
		S.Static(basePath, path, *S.invalidHandler)
	} else {
		S.engine.Static(basePath, path)
	}
	return nil
}

func (S *Server) SetInvalid(handler gin.HandlerFunc) {
	S.invalidHandler = &handler
	S.engine.HandleMethodNotAllowed = true
	S.engine.NoRoute(*S.invalidHandler)
	S.engine.NoMethod(*S.invalidHandler)
}

func (S *Server) Static(urlPrefix, fsRoot string, invalidHandler gin.HandlerFunc) {
	urlPrefix = path.Clean(fmt.Sprintf("/%s", urlPrefix))
	fsRoot = filepath.Clean(fsRoot)
	fileServer := http.StripPrefix(urlPrefix, http.FileServer(http.Dir(fsRoot)))
	root := fmt.Sprintf("%s%s", fsRoot, string(os.PathSeparator))

	handler := func(c *gin.Context) {
		filePath := filepath.Join(fsRoot, filepath.FromSlash(c.Param("filepath")))

		if !strings.HasPrefix(fmt.Sprintf("%s%s", filePath, string(os.PathSeparator)), root) {
			invalidHandler(c)
			return
		}

		if info, err := os.Stat(filePath); err != nil || info.IsDir() {
			invalidHandler(c)
			return
		}

		fileServer.ServeHTTP(c.Writer, c.Request)
	}
	S.RegisterRoute("GET", fmt.Sprintf("%s/*filepath", urlPrefix), handler)
}

func (S *Server) StaticFile(urlPath string, filePath string, invalidHandler gin.HandlerFunc) {
	handler := func(c *gin.Context) {
		if _, err := os.Stat(filePath); err != nil {
			invalidHandler(c)
			return
		}
		http.ServeFile(c.Writer, c.Request, filePath)
	}
	S.RegisterRoute("GET", urlPath, handler)
}

func (S *Server) ListenAndServe() error {
	httpServerConfiguration := S.cfg.HTTPServer
	if !httpServerConfiguration.Enabled {
		return nil
	}

	addr := fmt.Sprintf("%s:%d", httpServerConfiguration.Address, httpServerConfiguration.Port)
	slog.Info("listening", "addr", addr)

	if httpServerConfiguration.TlsConfiguration.Enable {
		return S.engine.RunTLS(addr, httpServerConfiguration.TlsConfiguration.CertFile, httpServerConfiguration.TlsConfiguration.KeyFile)
	}
	return S.engine.Run(addr)
}
