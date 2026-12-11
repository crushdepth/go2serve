// Copyright (c) 2025 Simon Wilkinson. All rights reserved.
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// safeFS is an http.FileSystem that serves files from a document root. It
// follows symlinks only while they stay inside the root, never serves hidden
// files, serves only regular files and directories, and can disable
// directory listings.
//
// Policy decisions (containment, hidden files) are made on the path resolved
// with filepath.EvalSymlinks. The open itself goes through an os.Root handle,
// which refuses to leave the root even if a path component is swapped for a
// symlink after the policy check ran. A race on a writable docroot can
// therefore at worst select a different file *inside* the root, never one
// outside it.
type safeFS struct {
	root    string   // canonical absolute path, no trailing separator
	dir     *os.Root // handle on root; every open goes through it
	listing bool
}

// newSafeFS constructs a safeFS rooted at root, resolving any symlinks in the
// root path itself so the canonical path is fixed at startup.
func newSafeFS(root string, listing bool) (safeFS, error) {
	canonical, err := filepath.EvalSymlinks(root)
	if err != nil {
		return safeFS{}, fmt.Errorf("document root: %w", err)
	}
	abs, err := filepath.Abs(canonical)
	if err != nil {
		return safeFS{}, fmt.Errorf("document root: %w", err)
	}
	dir, err := os.OpenRoot(abs)
	if err != nil {
		return safeFS{}, fmt.Errorf("document root: %w", err)
	}
	return safeFS{root: abs, dir: dir, listing: listing}, nil
}

// errListingDisabled is returned by directory reads when listings are off.
// http.FileServer turns it into a 500, so a listing can never be produced even
// if the early index.html check in Open is somehow bypassed.
var errListingDisabled = errors.New("go2serve: directory listing disabled")

// Open resolves name relative to the document root and opens it.
//
// Every refusal (hidden file, escape from the root, nonexistent path, special
// file) is reported as fs.ErrNotExist, so http.FileServer answers 404 and the
// response does not reveal why a path was refused or whether something exists
// outside the root. The one exception is a permission error on an in-root file
// or a directory without a servable index.html under --no-listing (403).
func (s safeFS) Open(name string) (http.File, error) {
	rel, err := s.resolve(name)
	if err != nil {
		return nil, err
	}
	f, info, err := s.open(rel)
	if err != nil {
		return nil, err
	}
	// With listings disabled, refuse a directory unless http.FileServer will
	// actually be able to serve its index.html. Checking only that index.html
	// "exists" is not enough: if FileServer's own open of it fails (unreadable,
	// a directory, a symlink to a hidden file) it silently falls back to a
	// listing. The listingFile wrapper below is the fail-closed backstop.
	if info.IsDir() && !s.listing && !s.indexServable(name) {
		f.Close()
		return nil, fs.ErrPermission
	}
	return listingFile{File: f, atRoot: rel == ".", noListing: !s.listing}, nil
}

// resolve maps a request path to a path relative to the root, after following
// symlinks, and applies the containment and hidden-file policies to both the
// requested and the resolved path. Every failure is fs.ErrNotExist.
func (s safeFS) resolve(name string) (string, error) {
	// Refuse hidden files (dotfiles, editor backups) regardless of listing
	// mode. A web server has no legitimate reason to expose .git/, .env,
	// .htpasswd, editor backups, etc. The top-level .well-known directory
	// (RFC 8615) is exempt: it is the standard public location for files that
	// are meant to be served (security.txt, ACME challenges).
	if isHidden(name) {
		return "", fs.ErrNotExist
	}
	cleaned := filepath.Join(s.root, filepath.FromSlash(path.Clean("/"+name)))
	resolved, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		// ENOENT, ENOTDIR, ENAMETOOLONG, EACCES on a parent, a dangling or
		// escaping symlink chain: all look the same from outside.
		return "", fs.ErrNotExist
	}
	// Reject any path that resolves outside the root, including via symlinks.
	// filepath.Rel is used rather than a string-prefix check because the
	// prefix approach breaks when root is "/" ("/" + sep == "//").
	rel, err := filepath.Rel(s.root, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fs.ErrNotExist
	}
	// Re-apply the hidden-file policy to the *resolved* path, not just the
	// request name. This closes a bypass where a symlink with a non-dot name
	// (e.g. "foo" → ".git") would pass the name check above yet resolve to a
	// dotfile inside the root.
	if isHidden(filepath.ToSlash(rel)) {
		return "", fs.ErrNotExist
	}
	return rel, nil
}

// open opens an already-resolved relative path through the os.Root handle and
// allows only regular files and directories. Special files are refused before
// opening (open(2) on a FIFO with no writer blocks forever, pinning a
// goroutine and a connection slot) and the type is re-checked on the open
// file.
func (s safeFS) open(rel string) (*os.File, fs.FileInfo, error) {
	pre, err := s.dir.Lstat(rel)
	if err != nil || !(pre.Mode().IsRegular() || pre.IsDir()) {
		return nil, nil, fs.ErrNotExist
	}
	f, err := s.dir.Open(rel)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil, nil, fs.ErrPermission
		}
		return nil, nil, fs.ErrNotExist
	}
	info, err := f.Stat()
	if err != nil || !(info.Mode().IsRegular() || info.IsDir()) {
		f.Close()
		return nil, nil, fs.ErrNotExist
	}
	return f, info, nil
}

// indexServable reports whether dirName/index.html would be served by Open:
// it passes the same policy checks, is a regular file, and can be opened.
func (s safeFS) indexServable(dirName string) bool {
	rel, err := s.resolve(path.Join("/", dirName, "index.html"))
	if err != nil {
		return false
	}
	f, info, err := s.open(rel)
	if err != nil {
		return false
	}
	f.Close()
	return info.Mode().IsRegular()
}

// isHidden reports whether the request path contains a hidden segment and so
// must not be served. The "." and ".." navigation segments are ignored (path
// traversal is handled separately).
func isHidden(name string) bool {
	for i, seg := range strings.Split(path.Clean("/"+name), "/") {
		switch seg {
		case "", ".", "..":
			continue
		}
		// After Clean("/"+name), index 1 is the first real path segment.
		if hiddenName(seg, i == 1) {
			return true
		}
	}
	return false
}

// hiddenName reports whether a single path segment is hidden:
//   - dotfiles and dot-directories (.git, .env, .htpasswd, Vim .swp files),
//     except .well-known when it is the first segment (RFC 8615 defines it
//     only at the origin root);
//   - editor backup and autosave files: "name~" and "#name#".
func hiddenName(seg string, topLevel bool) bool {
	if seg == ".well-known" {
		return !topLevel
	}
	if strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, "~") {
		return true
	}
	return len(seg) > 1 && strings.HasPrefix(seg, "#") && strings.HasSuffix(seg, "#")
}

// listingFile wraps an opened file. For directories it omits hidden entries
// from listings, matching the access policy enforced by Open, and when
// listings are disabled it refuses to read the directory at all. It
// implements ReadDir (the path http.FileServer uses for fs.ReadDirFile) as
// well as the legacy Readdir.
type listingFile struct {
	http.File
	atRoot    bool // the directory is the document root
	noListing bool // listings are disabled: fail every directory read
}

func (f listingFile) ReadDir(n int) ([]fs.DirEntry, error) {
	if f.noListing {
		return nil, errListingDisabled
	}
	rdf, ok := f.File.(fs.ReadDirFile)
	if !ok {
		return nil, errors.New("go2serve: underlying file does not support ReadDir")
	}
	entries, err := rdf.ReadDir(n)
	filtered := entries[:0]
	for _, e := range entries {
		if !hiddenName(e.Name(), f.atRoot) {
			filtered = append(filtered, e)
		}
	}
	return filtered, err
}

func (f listingFile) Readdir(n int) ([]fs.FileInfo, error) {
	if f.noListing {
		return nil, errListingDisabled
	}
	infos, err := f.File.Readdir(n)
	filtered := infos[:0]
	for _, fi := range infos {
		if !hiddenName(fi.Name(), f.atRoot) {
			filtered = append(filtered, fi)
		}
	}
	return filtered, err
}

// newFileHandler returns an http.Handler that serves static files from root.
// Only GET and HEAD are accepted; other methods get 405. Security headers are
// added separately by securityHeaders so that they cover every response,
// including ones produced by outer middleware such as the rate limiter.
func newFileHandler(root string, listing bool) (http.Handler, error) {
	safe, err := newSafeFS(root, listing)
	if err != nil {
		return nil, err
	}
	srv := http.FileServer(safe)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header()["Allow"] = hdrAllow
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		srv.ServeHTTP(w, r)
	}), nil
}

// Pre-allocated header values avoid per-request slice allocations.
// Keys are already in canonical MIME form, so map assignment bypasses
// the textproto.CanonicalMIMEHeaderKey scan done by Header.Set.
var (
	hdrNoSniff  = []string{"nosniff"}
	hdrDeny     = []string{"DENY"}
	hdrReferrer = []string{"strict-origin-when-cross-origin"}
	hdrAllow    = []string{"GET, HEAD"}
)

// securityHeaders wraps next so that every response carries the security
// headers. It goes outside every handler that can write a response (only
// streamStallGuard, which writes nothing itself, wraps it). hsts and csp are
// included only when non-empty; pass an empty hsts on plain-HTTP listeners.
func securityHeaders(next http.Handler, hsts, csp string) http.Handler {
	// Pre-build optional header slices so the closure captures them without
	// allocating on every request.
	var hdrHSTS, hdrCSP []string
	if hsts != "" {
		hdrHSTS = []string{hsts}
	}
	if csp != "" {
		hdrCSP = []string{csp}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h["X-Content-Type-Options"] = hdrNoSniff
		h["X-Frame-Options"] = hdrDeny
		h["Referrer-Policy"] = hdrReferrer
		if hdrHSTS != nil {
			h["Strict-Transport-Security"] = hdrHSTS
		}
		if hdrCSP != nil {
			h["Content-Security-Policy"] = hdrCSP
		}
		next.ServeHTTP(w, r)
	})
}
