// Package web embeds the graphical interface the daemon serves on
// localhost.
package web

import (
	"embed"
	"io/fs"
)

//go:embed static
var static embed.FS

// FS is the UI's files.
func FS() fs.FS {
	sub, _ := fs.Sub(static, "static")
	return sub
}
