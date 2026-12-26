package middleware

import (
	"bytes"
	"net/http"

	"github.com/gin-gonic/gin"
)

type captureWriter struct {
	gin.ResponseWriter
	body *bytes.Buffer
}

func (C *captureWriter) Write(b []byte) (int, error) {
	_, err := C.body.Write(b)
	if err != nil {
		return 0, err
	}
	return C.ResponseWriter.Write(b)
}

func (C *captureWriter) WriteString(s string) (int, error) {
	_, err := C.body.WriteString(s)
	if err != nil {
		return 0, err
	}
	return C.ResponseWriter.WriteString(s)
}

func CaptureBody(c *gin.Context) *bytes.Buffer {
	bodyWriter := &captureWriter{ResponseWriter: c.Writer, body: &bytes.Buffer{}}
	c.Writer = bodyWriter
	return bodyWriter.body
}

type MaxBodyBytesOpts struct {
	MaxBytes func() int64
	Minimum  int64
}

func (M *Manager) MaxBodyBytes(opts MaxBodyBytesOpts) gin.HandlerFunc {
	maxBytes := opts.MaxBytes
	minimum := opts.Minimum
	response := M.response

	return func(c *gin.Context) {
		limit := maxBytes()
		if limit < minimum {
			limit = minimum
		}
		if c.Request.ContentLength > limit {
			response.Abort(c, http.StatusRequestEntityTooLarge)
			return
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
		c.Next()
	}
}
