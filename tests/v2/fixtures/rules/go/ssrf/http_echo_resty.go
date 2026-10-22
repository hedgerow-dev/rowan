package ssrf

import (
	"github.com/gin-gonic/gin"
	"github.com/go-resty/resty/v2"
	"github.com/labstack/echo/v4"
)

type svc struct {
	rc *resty.Client
}

func (s *svc) echoFetch(c echo.Context) error {
	_, err := s.rc.R().SetHeader("Accept", "application/json").Get(c.QueryParam("url")) // expect: http_input
	return err
}

type hook struct {
	URL string `json:"url"`
}

func (s *svc) ginHook(c *gin.Context) {
	var h hook
	if err := c.BindJSON(&h); err != nil {
		return
	}
	resty.New().R().SetBody(h).Post(h.URL) // expect: http_input
}
