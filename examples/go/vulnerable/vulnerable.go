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

func handler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
    username := r.URL.Query().Get("name")
    query := "SELECT * FROM users WHERE name = '" + username + "'"
    _, _ = db.Query(query)

    commandInput := r.FormValue("command")
    command := "echo " + commandInput
    _ = exec.Command("sh", "-c", command).Run()

    filename := r.URL.Query().Get("file")
    _, _ = os.ReadFile(filename)
}

func hashes() {
    _ = md5.New()
    _ = sha1.New()
}

var insecureTLS = &tls.Config{InsecureSkipVerify: true}
var server = &http.Server{Handler: http.DefaultServeMux}
