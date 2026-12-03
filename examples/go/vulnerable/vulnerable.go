package vulnerable

import (
    "crypto/md5"
    "crypto/sha1"
    "crypto/tls"
    "database/sql"
    "net/http"
    "os"
    "os/exec"
)

func run(input string) error {
    if err := exec.Command("sh", "-c", input).Run(); err != nil { return err }
    _, _ = os.ReadFile(input)
    return nil
}

func query(db *sql.DB, input string) {
    _, _ = db.Query("SELECT * FROM users WHERE name = '" + input + "'")
}

func hashes() {
    _ = md5.New()
    _ = sha1.New()
}

var insecureTLS = &tls.Config{InsecureSkipVerify: true}
var server = &http.Server{Handler: http.DefaultServeMux}
