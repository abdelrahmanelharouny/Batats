package secure

import (
    "database/sql"
    "net/http"
    "time"
)

func query(db *sql.DB, input string) {
    _, _ = db.Query("SELECT * FROM users WHERE name = ?", input)
}

var server = &http.Server{
    Handler:      http.DefaultServeMux,
    ReadTimeout:  5 * time.Second,
    WriteTimeout: 10 * time.Second,
    IdleTimeout:  60 * time.Second,
}
