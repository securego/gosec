package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG201 - SQL injection via format string
var SampleCodeG201 = []CodeSample{
	{
		Code: []string{`
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, _ := sql.Open("mysql", "user:pass@/dbname")
	var query string
	if len(os.Args) > 1 {
		query = fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", os.Args[1])
	}
	db.Query(query)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	{
		Code: []string{`
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, _ := sql.Open("mysql", "user:pass@/dbname")
	query := "SELECT * FROM users"
	if len(os.Args) > 1 {
		query = fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", os.Args[1])
	}
	db.Query(query)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	{
		Code: []string{`
package main

import (
	"database/sql"
	"fmt"
	"os"
)

var query string

func main() {
	db, _ := sql.Open("mysql", "user:pass@/dbname")
	query = fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", os.Args[1])
	db.Query(query)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	{
		Code: []string{`
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, _ := sql.Open("mysql", "user:pass@/dbname")
	var query string
	query = fmt.Sprintf("SELECT * FROM users LIMIT %d", len(os.Args))
	db.Query(query)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	{
		Code: []string{`
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, _ := sql.Open("mysql", "user:pass@/dbname")
	query := "SELECT * FROM users"
	db.Query(query)
	query = fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", os.Args[1])
	fmt.Println(query)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	{[]string{`
// Format string without proper quoting
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := fmt.Sprintf("SELECT * FROM foo where name = '%s'", os.Args[1])
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Format string without proper quoting case insensitive
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := fmt.Sprintf("select * from foo where name = '%s'", os.Args[1])
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Format string without proper quoting with context
package main
import (
	"context"
	"database/sql"
	"fmt"
	"os"
)

func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := fmt.Sprintf("select * from foo where name = '%s'", os.Args[1])
	rows, err := db.QueryContext(context.Background(), q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Format string without proper quoting with transaction
package main
import (
	"context"
	"database/sql"
	"fmt"
	"os"
)

func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	tx, err := db.Begin()
	if err != nil {
		panic(err)
	}
	defer tx.Rollback()
	q := fmt.Sprintf("select * from foo where name = '%s'", os.Args[1])
	rows, err := tx.QueryContext(context.Background(), q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
	if err := tx.Commit(); err != nil {
		panic(err)
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Format string without proper quoting with connection
package main
import (
	"context"
	"database/sql"
	"fmt"
	"os"
)

func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	conn, err := db.Conn(context.Background())
	if err != nil {
		panic(err)
	}
	q := fmt.Sprintf("select * from foo where name = '%s'", os.Args[1])
	rows, err := conn.QueryContext(context.Background(), q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
	if err := conn.Close(); err != nil {
		panic(err)
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Format string false positive, safe string spec.
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := fmt.Sprintf("SELECT * FROM foo where id = %d", os.Args[1])
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Format string false positive
package main

import (
		"database/sql"
)

const staticQuery = "SELECT * FROM foo WHERE age < 32"

func main(){
		db, err := sql.Open("sqlite3", ":memory:")
		if err != nil {
			panic(err)
		}
		rows, err := db.Query(staticQuery)
		if err != nil {
			panic(err)
		}
		defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Format string false positive, quoted formatter argument.
package main

import (
	"database/sql"
	"fmt"
	"os"
	"github.com/lib/pq"
)

func main(){
	db, err := sql.Open("postgres", "localhost")
	if err != nil {
		panic(err)
	}
	q := fmt.Sprintf("SELECT * FROM %s where id = 1", pq.QuoteIdentifier(os.Args[1]))
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// false positive
package main

import (
	"database/sql"
	"fmt"
)

const Table = "foo"
func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := fmt.Sprintf("SELECT * FROM %s where id = 1", Table)
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main
import (
	"fmt"
)

func main(){
	fmt.Sprintln()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Format string with \n\r
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := fmt.Sprintf("SELECT * FROM foo where\n name = '%s'", os.Args[1])
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Format string with \n\r
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := fmt.Sprintf("SELECT * FROM foo where\nname = '%s'", os.Args[1])
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// SQLI by db.Query(some).Scan(&other)
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	var name string
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := fmt.Sprintf("SELECT name FROM users where id = '%s'", os.Args[1])
	row := db.QueryRow(q)
	err = row.Scan(&name)
	if err != nil {
		panic(err)
	}
	defer db.Close()
}`}, 1, gosec.NewConfig()},
	{[]string{`
// SQLI by db.Query(some).Scan(&other)
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	var name string
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := fmt.Sprintf("SELECT name FROM users where id = '%s'", os.Args[1])
	err = db.QueryRow(q).Scan(&name)
	if err != nil {
		panic(err)
	}
	defer db.Close()
}`}, 1, gosec.NewConfig()},
	{[]string{`
// SQLI by db.Prepare(some)
package main

import (
	"database/sql"
	"fmt"
	"log"
	"os"
)

const Table = "foo"

func main() {
	var album string
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := fmt.Sprintf("SELECT name FROM users where '%s' = ?", os.Args[1])
	stmt, err := db.Prepare(q)
	if err != nil {
		log.Fatal(err)
	}
	stmt.QueryRow(fmt.Sprintf("%s", os.Args[2])).Scan(&album)
	if err != nil {
		if err == sql.ErrNoRows {
			log.Fatal(err)
		}
	}
	defer stmt.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// SQLI by db.PrepareContext(some)
package main

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"os"
)

const Table = "foo"

func main() {
	var album string
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := fmt.Sprintf("SELECT name FROM users where '%s' = ?", os.Args[1])
	stmt, err := db.PrepareContext(context.Background(), q)
	if err != nil {
		log.Fatal(err)
	}
	stmt.QueryRow(fmt.Sprintf("%s", os.Args[2])).Scan(&album)
	if err != nil {
		if err == sql.ErrNoRows {
			log.Fatal(err)
		}
	}
	defer stmt.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// false positive
package main

import (
	"database/sql"
	"fmt"
	"log"
	"os"
)

const Table = "foo"

func main() {
	var album string
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	stmt, err := db.Prepare("SELECT * FROM album WHERE id = ?")
	if err != nil {
		log.Fatal(err)
	}
	stmt.QueryRow(fmt.Sprintf("%s", os.Args[1])).Scan(&album)
	if err != nil {
		if err == sql.ErrNoRows {
			log.Fatal(err)
		}
	}
	defer stmt.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Safe verb (%d) with tainted input - no string injection risk
package main

import (
	"database/sql"
	"fmt"
	"os"
	"strconv"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	id, _ := strconv.Atoi(os.Args[1]) // tainted but used with %d
	q := fmt.Sprintf("SELECT * FROM foo WHERE id = %d", id)
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Mixed args: unsafe %s (tainted) + safe %d (constant)
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := fmt.Sprintf("SELECT * FROM %s WHERE id = %d", os.Args[1], 42) // tainted table + safe int
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// All args constant but unsafe verb present - safe
package main

import (
	"database/sql"
	"fmt"
)

const name = "admin"

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name)
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Formatter from concatenation - risky
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	base := "SELECT * FROM foo WHERE"
	q := fmt.Sprintf(base + " name = '%s'", os.Args[1])
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// No unsafe % verb but SQL pattern + tainted concat - G202, not G201
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := "SELECT * FROM foo WHERE name = " + os.Args[1] // concat, no %
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()}, // G201 should NOT flag (G202 does)
	{[]string{`
// Fprintf to os.Stderr - no issue
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := fmt.Sprintf("SELECT * FROM foo WHERE name = '%s'", os.Args[1])
	fmt.Fprintf(os.Stderr, "Debug query: %s\n", q) // log, not exec
	rows, err := db.Query("SELECT * FROM foo")
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// strconv.Itoa formatted with %s - safe
package main

import (
	"database/sql"
	"os"
	"fmt"
	"strconv"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	id := len(os.Args)
	q := fmt.Sprintf("SELECT * FROM users WHERE id = %s", strconv.Itoa(id))
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// strconv.Itoa mixed with a user string - still flagged
package main

import (
	"database/sql"
	"os"
	"fmt"
	"strconv"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := fmt.Sprintf("SELECT * FROM users WHERE id = %s AND name = '%s'", strconv.Itoa(len(os.Args)), os.Args[1])
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Query variable declared with var - risky
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	var q = fmt.Sprintf("SELECT * FROM foo WHERE name = '%s'", os.Args[1])
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Query variable declared with typed var - risky
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	var q string = fmt.Sprintf("SELECT * FROM foo WHERE name = '%s'", os.Args[1])
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Package-level query variable declared with var - risky
package main

import (
	"database/sql"
	"fmt"
	"os"
)

var pkgQuery = fmt.Sprintf("SELECT * FROM foo WHERE name = '%s'", os.Args[1])

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.Query(pkgQuery)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Query variable declared with var and constant argument - safe
package main

import (
	"database/sql"
	"fmt"
)

const safeName = "admin"

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	var q = fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", safeName)
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Direct fmt.Sprintf passed to db.Query
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.Query(fmt.Sprintf("SELECT * FROM foo WHERE name = '%s'", os.Args[1]))
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Direct fmt.Sprintf passed to db.QueryRow().Scan()
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	var name string
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	err = db.QueryRow(fmt.Sprintf("SELECT name FROM users WHERE id = '%s'", os.Args[1])).Scan(&name)
	if err != nil {
		panic(err)
	}
	defer db.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Direct fmt.Sprintf passed to db.QueryContext
package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.QueryContext(context.Background(), fmt.Sprintf("SELECT * FROM foo WHERE name = '%s'", os.Args[1]))
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Direct fmt.Sprintf with constant arg - safe
package main

import (
	"database/sql"
	"fmt"
)

const safeTable = "foo"

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.Query(fmt.Sprintf("SELECT * FROM %s WHERE id = 1", safeTable))
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// SQL call in a return statement
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func find(db *sql.DB) (*sql.Rows, error) {
	return db.Query(fmt.Sprintf("SELECT * FROM foo WHERE name = '%s'", os.Args[1]))
}

func main() {}
`}, 1, gosec.NewConfig()},
	{[]string{`
// SQL call in a var declaration
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	var rows, qerr = db.Query(fmt.Sprintf("SELECT * FROM foo WHERE name = '%s'", os.Args[1]))
	if qerr != nil {
		panic(qerr)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// SQL call in a defer statement
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	defer db.Exec(fmt.Sprintf("SELECT * FROM foo WHERE name = '%s'", os.Args[1]))
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Format string built from concatenated constants - risky
package main

import (
	"database/sql"
	"fmt"
	"os"
)

const (
	selectUsers = "SELECT * FROM users"
	whereName   = " WHERE name = '%s'"
	userByName  = selectUsers + whereName
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.Query(fmt.Sprintf(userByName, os.Args[1]))
	if err != nil {
		panic(err)
	}
	defer rows.Close()
	q := fmt.Sprintf(userByName, os.Args[1])
	rows, err = db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 2, gosec.NewConfig()},
	{[]string{`
// Format string constant declared in another file - risky
package main

const userByName = "SELECT * FROM users WHERE name = '%s'"
`, `
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.Query(fmt.Sprintf(userByName, os.Args[1]))
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// Format string built from concatenated constants with constant args - safe
package main

import (
	"database/sql"
	"fmt"
)

const (
	selectUsers = "SELECT * FROM users"
	whereName   = " WHERE name = '%s'"
	userByName  = selectUsers + whereName
	admin       = "admin"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.Query(fmt.Sprintf(selectUsers+whereName, admin))
	if err != nil {
		panic(err)
	}
	defer rows.Close()
	q := fmt.Sprintf(userByName, admin)
	rows, err = db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},

	{
		Code: []string{`
package main

import (
    "database/sql"
    "fmt"
    "os"
)

func main() {
    db, _ := sql.Open("mysql", "user:pass@/dbname")
    user := os.Args[1]
    query := fmt.Sprint("SELECT * FROM users WHERE name = '", user, "'")
    db.Query(query)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	{
		Code: []string{`
package main

import (
    "database/sql"
    "fmt"
    "os"
)

func main() {
    db, _ := sql.Open("mysql", "user:pass@/dbname")
    db.Query(fmt.Sprintln("SELECT * FROM users WHERE name =", os.Args[1]))
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	{
		Code: []string{`
package main

import (
    "database/sql"
    "fmt"
    "strconv"

    "github.com/lib/pq"
)

func main() {
    db, _ := sql.Open("mysql", "user:pass@/dbname")
    const table = "users"
    limit := 10
    active := true
    query := fmt.Sprint("SELECT * FROM ", pq.QuoteIdentifier(table),
        " WHERE active = ", active, " LIMIT ", strconv.Itoa(limit),
        " OFFSET ", 0)
    db.Query(query)
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	{
		Code: []string{`
package main

import (
    "fmt"
    "os"
)

func main() {
    fmt.Println(fmt.Sprint("Hello ", os.Args[1]))
    fmt.Println(fmt.Sprintln("Hello", os.Args[1]))
}
`},
		Errors: 0,
		Config: gosec.NewConfig(),
	},
	{
		Code: []string{`
package main

import (
	"database/sql"
	. "fmt"
)

func main() {
	db, _ := sql.Open("mysql", "user:pass@/dbname")
	var user string
	query := Sprint("SELECT * FROM users WHERE name = '", user, "'")
	db.Query(query)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	{
		Code: []string{`
package main

import (
	"database/sql"
	"fmt"
)

type userID int

func (userID) String() string { return "1 OR 1=1" }

func main() {
	db, _ := sql.Open("mysql", "user:pass@/dbname")
	var id userID
	query := fmt.Sprint("SELECT * FROM users WHERE id = ", id)
	db.Query(query)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
	{
		Code: []string{`
package main

import (
	"database/sql"
	"fmt"
)

func userInput() string { return "x" }

func main() {
	db, _ := sql.Open("mysql", "user:pass@/dbname")
	query := fmt.Sprint("SELECT * FROM users WHERE name = '", userInput, "'")
	db.Query(query)
}
`},
		Errors: 1,
		Config: gosec.NewConfig(),
	},
}
