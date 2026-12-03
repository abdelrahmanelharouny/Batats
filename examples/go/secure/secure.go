package secure

import (
    "database/sql"
    "net/http"
    "os"
    "os/exec"
    "path/filepath"
    "time"
)

func query(db *sql.DB, input string) {
    _, _ = db.Query("SELECT * FROM users WHERE name = ?", input)
}

func readFixedReport() ([]byte, error) {
    fixedPath := filepath.Join("reports", "latest.txt")
    return os.ReadFile(fixedPath)
}

func runFixedCommand(input string) error {
    return exec.Command("grep", "-F", input, "records.txt").Run()
}

var server = &http.Server{
    Handler:      http.DefaultServeMux,
    ReadTimeout:  5 * time.Second,
    WriteTimeout: 10 * time.Second,
    IdleTimeout:  60 * time.Second,
}
