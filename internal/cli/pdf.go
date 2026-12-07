package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// chromeCandidates are tried in order when exporting a PDF.
var chromeCandidates = []string{
	"google-chrome", "chromium", "chromium-browser", "chrome",
	"/opt/pw-browsers/chromium-1243/chrome-linux64/chrome",
}

func htmlToPDF(htmlPath, pdfPath string) error {
	bin := findChrome()
	if bin == "" {
		return fmt.Errorf("no chromium or chrome binary found on PATH")
	}
	src, err := filepath.Abs(htmlPath)
	if err != nil {
		return err
	}
	dst, err := filepath.Abs(pdfPath)
	if err != nil {
		return err
	}
	cmd := exec.Command(bin,
		"--headless", "--no-sandbox", "--disable-gpu",
		"--no-pdf-header-footer",
		"--print-to-pdf="+dst,
		"file://"+src,
	)
	if err := cmd.Run(); err != nil {
		return err
	}
	if _, err := os.Stat(dst); err != nil {
		return fmt.Errorf("chrome ran but produced no PDF")
	}
	return nil
}

func findChrome() string {
	for _, c := range chromeCandidates {
		if filepath.IsAbs(c) {
			if _, err := os.Stat(c); err == nil {
				return c
			}
			continue
		}
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}
