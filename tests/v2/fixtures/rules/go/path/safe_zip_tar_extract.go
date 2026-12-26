package path

import (
	"archive/tar"
	"archive/zip"
	"io"
	"os"
	"path/filepath"
)

func safeZipExtract(f *zip.File, dest string) error {
	name := filepath.Base(f.Name)
	out, err := os.Create(filepath.Join(dest, name))
	if err != nil {
		return err
	}
	defer out.Close()
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	_, err = io.Copy(out, rc)
	return err
}

func safeTarExtract(tr *tar.Reader, dest string) error {
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		target := filepath.Join(dest, filepath.Clean("/"+hdr.Name))
		if err := os.WriteFile(target, nil, 0o600); err != nil {
			return err
		}
	}
}
