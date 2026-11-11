package sql

import (
	"context"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jmoiron/sqlx"
	"gorm.io/gorm"
)

type User struct{ ID int }

type api struct {
	db   *sqlx.DB
	gdb  *gorm.DB
	pool *pgxpool.Pool
}

func (a *api) list(c *gin.Context) {
	var users []User
	a.db.Select(&users, "SELECT * FROM users WHERE role = '"+c.Query("role")+"'") // expect: http_input
}

func (a *api) find(c *gin.Context) {
	var u User
	a.gdb.Raw("SELECT * FROM users WHERE email = '" + c.Param("email") + "'").Scan(&u) // expect: http_input
	a.gdb.WithContext(c).Exec("UPDATE users SET seen = 1 WHERE name = '" + c.PostForm("name") + "'") // expect: http_input
}

func (a *api) fiberSearch(c *fiber.Ctx) error {
	ctx := context.Background()
	_, err := a.pool.Query(ctx, "SELECT * FROM docs WHERE tag = '"+c.Query("tag")+"'") // expect: http_input
	return err
}

func (a *api) ginSearch(c *gin.Context) {
	a.pool.Query(c.Request.Context(), "SELECT * FROM docs WHERE tag = '"+c.Query("tag")+"'") // expect: http_input
}

type filter struct {
	Where string `json:"where"`
}

func (a *api) fiberFilter(c *fiber.Ctx) error {
	var f filter
	if err := c.BodyParser(&f); err != nil {
		return err
	}
	a.db.MustExec("DELETE FROM docs WHERE " + f.Where) // expect: http_input
	return nil
}
