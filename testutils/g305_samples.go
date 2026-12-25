package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG305 - File path traversal when extracting zip/tar archives
var SampleCodeG305 = []CodeSample{
	{[]string{`
package unzip

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
)

func unzip(archive, target string) error {
	reader, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(target, 0750); err != nil {
		return err
	}

	for _, file := range reader.File {
		path := filepath.Join(target, file.Name)
		if file.FileInfo().IsDir() {
			os.MkdirAll(path, file.Mode()) //#nosec
			continue
		}

		fileReader, err := file.Open()
		if err != nil {
			return err
		}
		defer fileReader.Close()

		targetFile, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, file.Mode())
		if err != nil {
			return err
		}
		defer targetFile.Close()

		if _, err := io.Copy(targetFile, fileReader); err != nil {
			return err
		}
	}

	return nil
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package unzip

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
)

func unzip(archive, target string) error {
	reader, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(target, 0750); err != nil {
		return err
	}

	for _, file := range reader.File {
                archiveFile := file.Name
		path := filepath.Join(target, archiveFile)
		if file.FileInfo().IsDir() {
			os.MkdirAll(path, file.Mode()) //#nosec
			continue
		}

		fileReader, err := file.Open()
		if err != nil {
			return err
		}
		defer fileReader.Close()

		targetFile, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, file.Mode())
		if err != nil {
			return err
		}
		defer targetFile.Close()

		if _, err := io.Copy(targetFile, fileReader); err != nil {
			return err
		}
	}

	return nil
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package zip

import (
    "archive/zip"
    "io"
    "os"
    "path"
)

func extractFile(f *zip.File, destPath string) error {
    filePath := path.Join(destPath, f.Name)
    os.MkdirAll(path.Dir(filePath), os.ModePerm)

    rc, err := f.Open()
    if err != nil {
        return err
    }
    defer rc.Close()

    fw, err := os.Create(filePath)
    if err != nil {
        return err
    }
    defer fw.Close()

    if _, err = io.Copy(fw, rc); err != nil {
        return err
    }

    if f.FileInfo().Mode()&os.ModeSymlink != 0 {
        return nil
    }

    if err = os.Chtimes(filePath, f.ModTime(), f.ModTime()); err != nil {
        return err
    }
    return os.Chmod(filePath, f.FileInfo().Mode())
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package tz

import (
    "archive/tar"
    "io"
    "os"
    "path"
)

func extractFile(f *tar.Header, tr *tar.Reader, destPath string) error {
    filePath := path.Join(destPath, f.Name)
    os.MkdirAll(path.Dir(filePath), os.ModePerm)

    fw, err := os.Create(filePath)
    if err != nil {
        return err
    }
    defer fw.Close()

    if _, err = io.Copy(fw, tr); err != nil {
        return err
    }

    if f.FileInfo().Mode()&os.ModeSymlink != 0 {
        return nil
    }

    if err = os.Chtimes(filePath, f.FileInfo().ModTime(), f.FileInfo().ModTime()); err != nil {
        return err
    }
    return os.Chmod(filePath, f.FileInfo().Mode())
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package unzip

import (
	"archive/zip"
	"path/filepath"
)

func extractPaths(reader *zip.Reader, target string) []string {
	var paths []string
	for _, file := range reader.File {
		var name = file.Name
		paths = append(paths, filepath.Join(target, name))
	}
	return paths
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package unzip

import (
	"archive/zip"
	"path/filepath"
)

func extractPaths(reader *zip.Reader, target string) []string {
	var paths []string
	for _, file := range reader.File {
		var name string = file.Name
		paths = append(paths, filepath.Join(target, name))
	}
	return paths
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package unzip

import (
	"archive/zip"
	"path/filepath"
)

func extractPaths(reader *zip.Reader, target string) []string {
	var paths []string
	for _, file := range reader.File {
		var prefix, name = "out", file.Name
		_ = prefix
		paths = append(paths, filepath.Join(target, name))
	}
	return paths
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package unzip

import (
	"archive/zip"
	"path/filepath"
)

func extractPaths(reader *zip.Reader, target string) []string {
	var paths []string
	for _, file := range reader.File {
		var name, comment = "fixed", file.Comment
		_ = comment
		paths = append(paths, filepath.Join(target, name))
	}
	return paths
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Cleaning the name of an archive entry keeps its leading ".." elements
package unzip

import (
	"archive/tar"
	"archive/zip"
	"path"
	"path/filepath"
)

func zipPaths(reader *zip.Reader, target string) []string {
	var paths []string
	for _, file := range reader.File {
		paths = append(paths, filepath.Join(target, filepath.Clean(file.Name)))
		paths = append(paths, filepath.Join(target, filepath.Clean(filepath.FromSlash(file.Name))))
		name := path.Clean(file.Name)
		paths = append(paths, filepath.Join(target, name))
	}
	return paths
}

func tarPath(header *tar.Header, target string) string {
	return filepath.Join(target, (header.Name))
}
`}, 4, gosec.NewConfig()},
	{[]string{`
// Names read through zip.FileHeader
package unzip

import (
	"archive/zip"
	"path/filepath"
)

func headerPath(header *zip.FileHeader, target string) string {
	return filepath.Join(target, header.Name)
}

func filePath(file *zip.File, target string) string {
	return filepath.Join(target, file.FileHeader.Name)
}
`}, 2, gosec.NewConfig()},
	{[]string{`
// The base name of an entry and a rooted name stay in the target (no issue)
package unzip

import (
	"archive/zip"
	"path/filepath"
)

func extractPaths(reader *zip.Reader, target string) []string {
	var paths []string
	for _, file := range reader.File {
		paths = append(paths, filepath.Join(target, filepath.Base(file.Name)))
		paths = append(paths, filepath.Join(target, filepath.Clean("/"+file.Name)))
	}
	return paths
}
`}, 0, gosec.NewConfig()},
}
