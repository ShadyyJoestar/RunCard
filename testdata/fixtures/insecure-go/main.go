package main

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
	"text/template"
)

func handler(w http.ResponseWriter, db *sql.DB, user string) {
	_ = md5.New()
	_ = template.New("x")
	_ = &tls.Config{InsecureSkipVerify: true}
	_ = exec.Command("sh", "-c", "echo "+user)
	_ = exec.Command("sh", "-c", "echo safe")
	q := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", user)
	_, _ = db.Query(q)
	_, _ = db.Query("SELECT * FROM users WHERE name = $1", user)
	_ = w
}

func main() {}