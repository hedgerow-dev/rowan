package path

import (
	"archive/tar"
	"archive/zip"
	"io"
	"os"
	"path/filepath"
)

func extractZipFile(f *zip.File, dest string) error {
	target := filepath.Join(dest, f.Name)
	out, err := os.Create(target) // expect: file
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

func extractZipReader(archive, dest string) error {
	r, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		if _, err := os.OpenFile(filepath.Join(dest, f.Name), os.O_CREATE|os.O_WRONLY, 0o600); err != nil { // expect: file
			return err
		}
	}
	return nil
}

func extractTar(tr *tar.Reader, dest string) error {
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dest, hdr.Name), nil, 0o600); err != nil { // expect: file
			return err
		}
	}
}
