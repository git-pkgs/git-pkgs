package analyzer

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/git-pkgs/git-pkgs/internal/config"
	"github.com/git-pkgs/git-pkgs/internal/depsource"
	"github.com/git-pkgs/gitignore"
	"github.com/git-pkgs/manifests"
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/utils/merkletrie"
)

func isSupplementFile(path string) bool {
	_, kind, ok := manifests.Identify(path)
	return ok && kind == manifests.Supplement
}

type Change struct {
	ManifestPath           string
	Ecosystem              string // the dependency's own ecosystem
	ManifestEcosystem      string // the ecosystem of the file that declares it
	Kind                   string
	Name                   string
	PURL                   string
	Source                 depsource.Source
	ChangeType             string // "added", "modified", "removed"
	Requirement            string
	PreviousRequirement    string
	PreviousSource         depsource.Source
	DependencyType         string
	PreviousDependencyType string
	Integrity              string
	Direct                 bool
}

type SnapshotEntry struct {
	Ecosystem         string // the dependency's own ecosystem
	ManifestEcosystem string // the ecosystem of the file that declares it
	Kind              string
	PURL              string
	Source            depsource.Source
	Requirement       string
	DependencyType    string
	Integrity         string
	Direct            bool
}

type SnapshotKey struct {
	ManifestPath string
	Name         string
	Requirement  string
}

type Snapshot map[SnapshotKey]SnapshotEntry

// ManifestLicense records the package license values declared by a manifest.
// Removed marks the manifest as absent from this commit onward.
type ManifestLicense struct {
	ManifestPath string
	Ecosystem    string
	Kind         string
	Licenses     []string
	LicenseFile  string
	Removed      bool
}

type Result struct {
	Changes          []Change
	Snapshot         Snapshot
	ManifestLicenses []ManifestLicense
}

type cachedDiff struct {
	added    []string
	modified []string
	deleted  []string
}

type Analyzer struct {
	blobCache       map[string]*manifests.ParseResult
	diffCache       map[string]*cachedDiff
	diffMu          sync.RWMutex
	repoPath        string
	ecosystemFilter config.EcosystemFilter
}

func New() *Analyzer {
	return &Analyzer{
		blobCache: make(map[string]*manifests.ParseResult),
		diffCache: make(map[string]*cachedDiff),
	}
}

// SetRepoPath sets the repository path for git shell commands.
func (a *Analyzer) SetRepoPath(path string) {
	a.repoPath = path
}

// SetEcosystemFilter limits which ecosystems are analyzed.
func (a *Analyzer) SetEcosystemFilter(filter config.EcosystemFilter) {
	a.ecosystemFilter = filter
}

func (a *Analyzer) allowsEcosystem(ecosystem string) bool {
	return a.ecosystemFilter.Allows(ecosystem)
}

// ClearBlobCache replaces the blobCache with a fresh empty map,
// allowing the GC to reclaim all cached parse results.
func (a *Analyzer) ClearBlobCache() {
	a.blobCache = make(map[string]*manifests.ParseResult)
}

// ClearDiffCache replaces the diffCache with a fresh empty map,
// allowing the GC to reclaim all cached diff entries.
func (a *Analyzer) ClearDiffCache() {
	a.diffMu.Lock()
	a.diffCache = make(map[string]*cachedDiff)
	a.diffMu.Unlock()
}

// PrefetchDiffs pre-computes diffs for all commits using a single git log command.
// Output is streamed via StdoutPipe so the raw git output is never held in memory.
func (a *Analyzer) PrefetchDiffs(hashes []plumbing.Hash, numWorkers int) {
	if len(hashes) == 0 || a.repoPath == "" {
		return
	}

	lastSHA := hashes[len(hashes)-1].String()
	firstSHA := hashes[0].String()

	if err := a.prefetchFromCmd(a.logCommand(firstSHA + "^.." + lastSHA)); err != nil {
		// Fallback for root commits: include first commit
		_ = a.prefetchFromCmd(a.logCommand(lastSHA))
	}
}

// logCommand lists the files each commit changed. A rename is listed as a delete
// and an add, and the user's diff.renames and log.showSignature have no effect.
func (a *Analyzer) logCommand(revisions string) *exec.Cmd {
	cmd := exec.Command("git", "log", "-z", "--name-status", "--no-renames", "--no-show-signature",
		"--format=COMMIT:%H", "--reverse", revisions)
	cmd.Dir = a.repoPath
	return cmd
}

// prefetchFromCmd streams the output of a git log -z --name-status command and
// populates the diff cache. The raw output is never buffered as a single allocation.
// With -z git separates the fields with NUL and leaves the paths unquoted.
func (a *Analyzer) prefetchFromCmd(cmd *exec.Cmd) error {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("creating stdout pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting git log: %w", err)
	}

	scanner := bufio.NewScanner(stdout)
	scanner.Split(scanNUL)
	var currentSHA string
	var currentDiff *cachedDiff

	for scanner.Scan() {
		// The first status of a commit follows a newline.
		field := strings.TrimPrefix(scanner.Text(), "\n")

		if sha, ok := strings.CutPrefix(field, "COMMIT:"); ok {
			if currentSHA != "" && currentDiff != nil {
				a.diffMu.Lock()
				a.diffCache[currentSHA] = currentDiff
				a.diffMu.Unlock()
			}
			currentSHA = sha
			currentDiff = &cachedDiff{}
			continue
		}

		if currentDiff == nil || field == "" || !scanner.Scan() {
			continue
		}

		path := scanner.Text()
		if _, _, ok := manifests.Identify(path); !ok {
			continue
		}
		switch field {
		case "A":
			currentDiff.added = append(currentDiff.added, path)
		case "M":
			currentDiff.modified = append(currentDiff.modified, path)
		case "D":
			currentDiff.deleted = append(currentDiff.deleted, path)
		}
	}

	// Save the last commit
	if currentSHA != "" && currentDiff != nil {
		a.diffMu.Lock()
		a.diffCache[currentSHA] = currentDiff
		a.diffMu.Unlock()
	}

	return cmd.Wait()
}

// scanNUL is a bufio.SplitFunc for fields that end with NUL.
func scanNUL(data []byte, _ bool) (int, []byte, error) {
	if i := bytes.IndexByte(data, 0); i >= 0 {
		return i + 1, data[:i], nil
	}
	return 0, nil, nil
}

func (a *Analyzer) AnalyzeCommit(commit *object.Commit, previousSnapshot Snapshot) (*Result, error) {
	if len(commit.ParentHashes) > 1 {
		return nil, nil
	}

	tree, err := commit.Tree()
	if err != nil {
		return nil, err
	}

	var parentTree *object.Tree
	if commit.NumParents() > 0 {
		parent, err := commit.Parent(0)
		if err != nil {
			return nil, err
		}
		parentTree, err = parent.Tree()
		if err != nil {
			return nil, err
		}
	}

	// Check for cached diff first (delete after read since each entry is consumed once)
	var added, modified, deleted []string
	commitHash := commit.Hash.String()
	a.diffMu.Lock()
	cached, hasCached := a.diffCache[commitHash]
	if hasCached {
		delete(a.diffCache, commitHash)
	}
	a.diffMu.Unlock()

	if hasCached {
		added = cached.added
		modified = cached.modified
		deleted = cached.deleted
	} else {
		// Fallback to go-git diff
		changes, err := object.DiffTree(parentTree, tree)
		if err != nil {
			return nil, err
		}

		for _, change := range changes {
			action, err := change.Action()
			if err != nil {
				continue
			}

			var path string
			if change.To.Name != "" {
				path = change.To.Name
			} else {
				path = change.From.Name
			}

			_, _, ok := manifests.Identify(path)
			if !ok {
				continue
			}

			switch action {
			case merkletrie.Insert:
				added = append(added, path)
			case merkletrie.Modify:
				modified = append(modified, path)
			case merkletrie.Delete:
				deleted = append(deleted, path)
			}
		}
	}

	if len(added) == 0 && len(modified) == 0 && len(deleted) == 0 {
		return nil, nil
	}

	result := &Result{
		Snapshot: copySnapshot(previousSnapshot),
	}

	for _, path := range added {
		if isSupplementFile(path) {
			continue
		}
		deps, err := a.parseManifestInTree(tree, path)
		if err != nil {
			return nil, err
		}
		if deps == nil {
			continue
		}
		if !a.allowsEcosystem(deps.Ecosystem) {
			continue
		}
		result.addManifestLicense(path, deps, false)

		// Merge integrity hashes from supplement files in same directory
		supHashes, err := a.parseSupplementsInDir(tree, filepath.Dir(path))
		if err != nil {
			return nil, err
		}

		for _, dep := range uniqueDependencies(deps.Dependencies) {
			integrity := dep.Integrity
			if integrity == "" {
				if h, ok := supHashes[supplementKey{dep.Name, dep.Version}]; ok {
					integrity = h
				}
			}
			change := Change{
				ManifestPath:      path,
				Ecosystem:         cmp.Or(dep.Ecosystem, deps.Ecosystem),
				ManifestEcosystem: deps.Ecosystem,
				Kind:              string(deps.Kind),
				Name:              dep.Name,
				PURL:              dep.PURL,
				Source:            depsource.From(dep.Source),
				ChangeType:        "added",
				Requirement:       dep.Version,
				DependencyType:    string(dep.Scope),
				Integrity:         integrity,
				Direct:            dep.Direct,
			}
			result.Changes = append(result.Changes, change)

			key := SnapshotKey{ManifestPath: path, Name: dep.Name, Requirement: dep.Version}
			result.Snapshot[key] = SnapshotEntry{
				Ecosystem:         cmp.Or(dep.Ecosystem, deps.Ecosystem),
				ManifestEcosystem: deps.Ecosystem,
				Kind:              string(deps.Kind),
				PURL:              dep.PURL,
				Source:            depsource.From(dep.Source),
				Requirement:       dep.Version,
				DependencyType:    string(dep.Scope),
				Integrity:         integrity,
				Direct:            dep.Direct,
			}
		}
	}

	for _, path := range modified {
		if isSupplementFile(path) {
			continue
		}
		var beforeDeps *manifests.ParseResult
		if parentTree != nil {
			beforeDeps, err = a.parseManifestInTree(parentTree, path)
			if err != nil {
				return nil, err
			}
		}
		afterDeps, err := a.parseManifestInTree(tree, path)
		if err != nil {
			return nil, err
		}
		if afterDeps == nil {
			continue
		}
		if !a.allowsEcosystem(afterDeps.Ecosystem) {
			for key := range result.Snapshot {
				if key.ManifestPath == path {
					delete(result.Snapshot, key)
				}
			}
			continue
		}
		result.addManifestLicense(path, afterDeps, false)

		// Merge integrity hashes from supplement files in same directory
		supHashes, err := a.parseSupplementsInDir(tree, filepath.Dir(path))
		if err != nil {
			return nil, err
		}

		// Build multi-maps by name for change detection, since lockfiles can
		// contain the same package at multiple versions (e.g. npm hoisting).
		beforeVersions := make(map[string][]manifests.Dependency)
		beforeByNameVersion := make(map[string]bool)
		if beforeDeps != nil {
			for _, dep := range beforeDeps.Dependencies {
				beforeVersions[dep.Name] = append(beforeVersions[dep.Name], dep)
				beforeByNameVersion[dep.Name+"\x00"+dep.Version] = true
			}
		}

		afterVersions := make(map[string][]manifests.Dependency)
		afterByNameVersion := make(map[string]bool)
		for _, dep := range afterDeps.Dependencies {
			afterVersions[dep.Name] = append(afterVersions[dep.Name], dep)
			afterByNameVersion[dep.Name+"\x00"+dep.Version] = true
		}

		// Remove all existing snapshot entries for this manifest before re-adding.
		// This handles stale entries that can accumulate when merge commits
		// (which are skipped) change the lockfile between snapshots.
		for key := range result.Snapshot {
			if key.ManifestPath == path {
				delete(result.Snapshot, key)
			}
		}

		for _, dep := range uniqueDependencies(afterDeps.Dependencies) {
			nameVersion := dep.Name + "\x00" + dep.Version

			integrity := dep.Integrity
			if integrity == "" {
				if h, ok := supHashes[supplementKey{dep.Name, dep.Version}]; ok {
					integrity = h
				}
			}

			key := SnapshotKey{ManifestPath: path, Name: dep.Name, Requirement: dep.Version}

			// Check if this exact name+version existed before
			if beforeByNameVersion[nameVersion] {
				// A declaration can change without a version change (scope, URL, branch, etc.).
				if before := changedDeclaration(beforeVersions[dep.Name], dep); before != nil {
					var oldScope string
					if before.Scope != dep.Scope {
						oldScope = string(before.Scope)
					}
					result.Changes = append(result.Changes, Change{
						ManifestPath:           path,
						Ecosystem:              cmp.Or(dep.Ecosystem, afterDeps.Ecosystem),
						ManifestEcosystem:      afterDeps.Ecosystem,
						Kind:                   string(afterDeps.Kind),
						Name:                   dep.Name,
						PURL:                   dep.PURL,
						Source:                 depsource.From(dep.Source),
						ChangeType:             "modified",
						Requirement:            dep.Version,
						DependencyType:         string(dep.Scope),
						PreviousDependencyType: oldScope,
						PreviousSource:         depsource.From(before.Source),
						Integrity:              integrity,
						Direct:                 dep.Direct,
					})
				}
			} else if versions, exists := beforeVersions[dep.Name]; exists {
				// Same name but different version - find which old version was replaced
				var replaced *manifests.Dependency
				for _, before := range versions {
					if !afterByNameVersion[dep.Name+"\x00"+before.Version] {
						replaced = &before
						break
					}
				}
				if replaced == nil {
					// All old versions still exist, this is a newly added version
					result.Changes = append(result.Changes, Change{
						ManifestPath:      path,
						Ecosystem:         cmp.Or(dep.Ecosystem, afterDeps.Ecosystem),
						ManifestEcosystem: afterDeps.Ecosystem,
						Kind:              string(afterDeps.Kind),
						Name:              dep.Name,
						PURL:              dep.PURL,
						Source:            depsource.From(dep.Source),
						ChangeType:        "added",
						Requirement:       dep.Version,
						DependencyType:    string(dep.Scope),
						Integrity:         integrity,
						Direct:            dep.Direct,
					})
				} else {
					result.Changes = append(result.Changes, Change{
						ManifestPath:        path,
						Ecosystem:           cmp.Or(dep.Ecosystem, afterDeps.Ecosystem),
						ManifestEcosystem:   afterDeps.Ecosystem,
						Kind:                string(afterDeps.Kind),
						Name:                dep.Name,
						PURL:                dep.PURL,
						Source:              depsource.From(dep.Source),
						ChangeType:          "modified",
						Requirement:         dep.Version,
						PreviousRequirement: replaced.Version,
						PreviousSource:      depsource.From(replaced.Source),
						DependencyType:      string(dep.Scope),
						Integrity:           integrity,
						Direct:              dep.Direct,
					})
				}
			} else {
				// Completely new package
				result.Changes = append(result.Changes, Change{
					ManifestPath:      path,
					Ecosystem:         cmp.Or(dep.Ecosystem, afterDeps.Ecosystem),
					ManifestEcosystem: afterDeps.Ecosystem,
					Kind:              string(afterDeps.Kind),
					Name:              dep.Name,
					PURL:              dep.PURL,
					Source:            depsource.From(dep.Source),
					ChangeType:        "added",
					Requirement:       dep.Version,
					DependencyType:    string(dep.Scope),
					Integrity:         integrity,
					Direct:            dep.Direct,
				})
			}

			result.Snapshot[key] = SnapshotEntry{
				Ecosystem:         cmp.Or(dep.Ecosystem, afterDeps.Ecosystem),
				ManifestEcosystem: afterDeps.Ecosystem,
				Kind:              string(afterDeps.Kind),
				PURL:              dep.PURL,
				Source:            depsource.From(dep.Source),
				Requirement:       dep.Version,
				DependencyType:    string(dep.Scope),
				Integrity:         integrity,
				Direct:            dep.Direct,
			}
		}

		// Check for removed dependencies
		if beforeDeps != nil {
			for _, dep := range uniqueDependencies(beforeDeps.Dependencies) {
				nameVersion := dep.Name + "\x00" + dep.Version
				if !afterByNameVersion[nameVersion] {
					// This exact name+version is gone
					if _, stillExists := afterVersions[dep.Name]; !stillExists {
						// Package completely removed (not just version change)
						result.Changes = append(result.Changes, Change{
							ManifestPath:      path,
							Ecosystem:         cmp.Or(dep.Ecosystem, beforeDeps.Ecosystem),
							ManifestEcosystem: beforeDeps.Ecosystem,
							Kind:              string(beforeDeps.Kind),
							Name:              dep.Name,
							PURL:              dep.PURL,
							Source:            depsource.From(dep.Source),
							ChangeType:        "removed",
							Requirement:       dep.Version,
							DependencyType:    string(dep.Scope),
							Integrity:         dep.Integrity,
							Direct:            dep.Direct,
						})
					}
					key := SnapshotKey{ManifestPath: path, Name: dep.Name, Requirement: dep.Version}
					delete(result.Snapshot, key)
				}
			}
		}
	}

	for _, path := range deleted {
		if isSupplementFile(path) {
			continue
		}
		var deps *manifests.ParseResult
		if parentTree != nil {
			deps, err = a.parseManifestInTree(parentTree, path)
			if err != nil {
				return nil, err
			}
		}
		if deps == nil {
			continue
		}
		if !a.allowsEcosystem(deps.Ecosystem) {
			continue
		}
		result.addManifestLicense(path, deps, true)

		for _, dep := range uniqueDependencies(deps.Dependencies) {
			result.Changes = append(result.Changes, Change{
				ManifestPath:      path,
				Ecosystem:         cmp.Or(dep.Ecosystem, deps.Ecosystem),
				ManifestEcosystem: deps.Ecosystem,
				Kind:              string(deps.Kind),
				Name:              dep.Name,
				PURL:              dep.PURL,
				Source:            depsource.From(dep.Source),
				ChangeType:        "removed",
				Requirement:       dep.Version,
				DependencyType:    string(dep.Scope),
				Integrity:         dep.Integrity,
				Direct:            dep.Direct,
			})

			key := SnapshotKey{ManifestPath: path, Name: dep.Name, Requirement: dep.Version}
			delete(result.Snapshot, key)
		}
	}

	return result, nil
}

func (r *Result) addManifestLicense(path string, parsed *manifests.ParseResult, removed bool) {
	if parsed == nil || parsed.Kind != manifests.Manifest {
		return
	}
	licenses := append([]string(nil), parsed.Licenses...)
	if licenses == nil {
		licenses = []string{}
	}
	r.ManifestLicenses = append(r.ManifestLicenses, ManifestLicense{
		ManifestPath: path,
		Ecosystem:    parsed.Ecosystem,
		Kind:         string(parsed.Kind),
		Licenses:     licenses,
		LicenseFile:  parsed.LicenseFile,
		Removed:      removed,
	})
}

// scopeOrder lists the scopes from the widest use to the narrowest. A
// declaration without a scope may be a runtime one.
var scopeOrder = []manifests.Scope{
	manifests.Runtime, "", manifests.Optional, manifests.Build, manifests.Test, manifests.Development,
}

// uniqueDependencies returns one declaration for each ecosystem, name and
// version: the one with the widest scope, and the first of those. A lock file
// lists a version once for every place it is installed in, some of them for
// development only, but a snapshot has a single row for it. The row is direct
// if any copy is.
func uniqueDependencies(deps []manifests.Dependency) []manifests.Dependency {
	unique := make([]manifests.Dependency, 0, len(deps))
	index := make(map[[3]string]int, len(deps))
	for _, dep := range deps {
		key := [3]string{dep.Ecosystem, dep.Name, dep.Version}
		i, seen := index[key]
		if !seen {
			index[key] = len(unique)
			unique = append(unique, dep)
			continue
		}
		direct := unique[i].Direct || dep.Direct
		if slices.Index(scopeOrder, dep.Scope) < slices.Index(scopeOrder, unique[i].Scope) {
			unique[i] = dep
		}
		unique[i].Direct = direct
	}
	return unique
}

// changedDeclaration finds a prior declaration of this version to compare.
// A package may be declared in multiple scopes: an exact match anywhere in
// the old declarations means this one did not change, unless a wider one that
// is gone now was the one listed. Otherwise, prefer the prior declaration in
// this scope before considering a scope move.
func changedDeclaration(versions []manifests.Dependency, dep manifests.Dependency) *manifests.Dependency {
	var sameScope, match *manifests.Dependency
	for i := range versions {
		old := &versions[i]
		if old.Version != dep.Version {
			continue
		}
		if old.Source == dep.Source && old.Scope == dep.Scope {
			return widerDeclaration(versions, dep)
		}
		if sameScope == nil && old.Scope == dep.Scope {
			sameScope = old
		}
		if match == nil || old.Source == dep.Source {
			match = old
		}
	}
	return cmp.Or(sameScope, match)
}

// widerDeclaration returns the declaration that was listed for this version
// when its scope is wider than that of dep, or nil.
func widerDeclaration(versions []manifests.Dependency, dep manifests.Dependency) *manifests.Dependency {
	for _, old := range uniqueDependencies(versions) {
		if old.Ecosystem == dep.Ecosystem && old.Version == dep.Version && old.Scope != dep.Scope {
			return &old
		}
	}
	return nil
}

// refusedByGoGit reports whether go-git looks up no file at path in any tree.
// It refuses control characters and parts such as .git.
func refusedByGoGit(path string) bool {
	_, err := (&object.Tree{}).FindEntry(path)
	return !errors.Is(err, object.ErrEntryNotFound) && !errors.Is(err, object.ErrDirectoryNotFound)
}

// parseManifestInTree returns nil without an error when tree has no file at
// path, go-git refuses the path or the file does not parse. An error means Git
// lists the file but its content cannot be read.
func (a *Analyzer) parseManifestInTree(tree *object.Tree, path string) (*manifests.ParseResult, error) {
	if refusedByGoGit(path) {
		return nil, nil
	}
	entry, err := tree.FindEntry(path)
	if errors.Is(err, object.ErrEntryNotFound) || errors.Is(err, object.ErrDirectoryNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if !entry.Mode.IsFile() {
		return nil, nil
	}

	file, err := tree.TreeEntryFile(entry)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	content, err := file.Contents()
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	cacheKey := file.Hash.String() + ":" + path
	if result, ok := a.blobCache[cacheKey]; ok {
		return result, nil
	}

	result, err := manifests.Parse(path, []byte(content))
	if err != nil {
		a.blobCache[cacheKey] = nil
		return nil, nil
	}

	a.blobCache[cacheKey] = result
	return result, nil
}

func (a *Analyzer) DependenciesAtCommit(commit *object.Commit) ([]Change, error) {
	tree, err := commit.Tree()
	if err != nil {
		return nil, err
	}

	var deps []Change

	err = tree.Files().ForEach(func(f *object.File) error {
		_, _, ok := manifests.Identify(f.Name)
		if !ok {
			return nil
		}
		if isSupplementFile(f.Name) {
			return nil
		}

		result, err := a.parseManifestInTree(tree, f.Name)
		if err != nil {
			return err
		}
		if result == nil {
			return nil
		}
		if !a.allowsEcosystem(result.Ecosystem) {
			return nil
		}

		supHashes, err := a.parseSupplementsInDir(tree, filepath.Dir(f.Name))
		if err != nil {
			return err
		}

		for _, dep := range uniqueDependencies(result.Dependencies) {
			integrity := dep.Integrity
			if integrity == "" {
				if h, ok := supHashes[supplementKey{dep.Name, dep.Version}]; ok {
					integrity = h
				}
			}
			deps = append(deps, Change{
				ManifestPath:      f.Name,
				Ecosystem:         cmp.Or(dep.Ecosystem, result.Ecosystem),
				ManifestEcosystem: result.Ecosystem,
				Kind:              string(result.Kind),
				Name:              dep.Name,
				PURL:              dep.PURL,
				Source:            depsource.From(dep.Source),
				Requirement:       dep.Version,
				DependencyType:    string(dep.Scope),
				Integrity:         integrity,
				Direct:            dep.Direct,
			})
		}

		return nil
	})

	return deps, err
}

// supplementKey identifies a dependency for supplement hash matching.
type supplementKey struct {
	name    string
	version string
}

// parseSupplementsInDir reads all supplement files in the same directory as the given path
// from the tree, and returns a map of name+version to integrity hash.
func (a *Analyzer) parseSupplementsInDir(tree *object.Tree, dir string) (map[supplementKey]string, error) {
	if tree == nil {
		return nil, nil
	}

	hashes := make(map[supplementKey]string)

	// Get the target directory's tree directly instead of iterating all files
	var targetTree *object.Tree
	if dir == "" || dir == "." {
		targetTree = tree
	} else {
		var err error
		targetTree, err = tree.Tree(dir)
		if errors.Is(err, object.ErrDirectoryNotFound) || errors.Is(err, object.ErrEntryNotFound) {
			return hashes, nil
		}
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", dir, err)
		}
	}

	// Iterate only direct entries in this directory (not recursive)
	for _, entry := range targetTree.Entries {
		// Skip subdirectories and non-regular files
		if !entry.Mode.IsFile() {
			continue
		}

		// Build the full path for identification
		var fullPath string
		if dir == "" || dir == "." {
			fullPath = entry.Name
		} else {
			fullPath = dir + "/" + entry.Name
		}

		if !isSupplementFile(fullPath) {
			continue
		}

		result, err := a.parseManifestInTree(tree, fullPath)
		if err != nil {
			return nil, err
		}
		if result == nil {
			continue
		}

		for _, dep := range result.Dependencies {
			if dep.Integrity != "" {
				hashes[supplementKey{dep.Name, dep.Version}] = dep.Integrity
			}
		}
	}

	return hashes, nil
}

func readFileInRoot(r *os.Root, name string) ([]byte, error) {
	f, err := r.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}

func (a *Analyzer) DependenciesInWorkingDir(root string, includeSubmodules bool) ([]Change, error) {
	var deps []Change

	// Scope all file reads to the repo directory. Manifest paths are
	// repo-controlled; a symlink named like a manifest could point anywhere.
	osRoot, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("opening root %q: %w", root, err)
	}
	defer func() { _ = osRoot.Close() }()

	// Load gitignore patterns and submodule paths
	matcher := gitignore.New(root)
	var submodulePaths map[string]bool
	if repo, err := git.PlainOpenWithOptions(root, &git.PlainOpenOptions{DetectDotGit: true}); err == nil {
		if wt, err := repo.Worktree(); err == nil {
			// Load submodule paths only if we need to skip them
			if !includeSubmodules {
				if submodules, err := wt.Submodules(); err == nil {
					submodulePaths = make(map[string]bool, len(submodules))
					for _, submodule := range submodules {
						config := submodule.Config()
						path := filepath.ToSlash(config.Path)
						submodulePaths[path] = true
					}
				}
			}
		}
	}

	err = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}

		osRel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		// Normalize to forward slashes for cross-platform consistency with git paths
		relPath := filepath.ToSlash(osRel)

		if info.IsDir() {
			// Always skip .git
			if info.Name() == ".git" {
				return filepath.SkipDir
			}
			// Skip directories that match gitignore patterns
			if relPath != "." && matcher.Match(relPath+"/") {
				return filepath.SkipDir
			}
			// Skip git submodule directories
			if submodulePaths != nil && submodulePaths[relPath] {
				return filepath.SkipDir
			}
			// Pick up nested .gitignore files
			if relPath != "." {
				nestedIgnore := filepath.Join(path, ".gitignore")
				if _, err := os.Stat(nestedIgnore); err == nil {
					matcher.AddFromFile(nestedIgnore, relPath)
				}
			}
			return nil
		}

		// Skip files that match gitignore patterns
		if matcher.Match(relPath) {
			return nil
		}

		_, _, ok := manifests.Identify(relPath)
		if !ok {
			return nil
		}

		if isSupplementFile(relPath) {
			return nil
		}

		content, err := readFileInRoot(osRoot, osRel)
		if err != nil {
			return nil
		}

		result, err := manifests.Parse(relPath, content)
		if err != nil || result == nil {
			return nil
		}
		if !a.allowsEcosystem(result.Ecosystem) {
			return nil
		}

		// Look for supplement files in the same directory
		supHashes := a.parseSupplementsInWorkingDir(osRoot, filepath.Dir(osRel), filepath.Dir(relPath))

		for _, dep := range uniqueDependencies(result.Dependencies) {
			integrity := dep.Integrity
			if integrity == "" {
				if h, ok := supHashes[supplementKey{dep.Name, dep.Version}]; ok {
					integrity = h
				}
			}
			deps = append(deps, Change{
				ManifestPath:      relPath,
				Ecosystem:         cmp.Or(dep.Ecosystem, result.Ecosystem),
				ManifestEcosystem: result.Ecosystem,
				Kind:              string(result.Kind),
				Name:              dep.Name,
				PURL:              dep.PURL,
				Source:            depsource.From(dep.Source),
				Requirement:       dep.Version,
				DependencyType:    string(dep.Scope),
				Integrity:         integrity,
				Direct:            dep.Direct,
			})
		}

		return nil
	})

	return deps, err
}

func (a *Analyzer) parseSupplementsInWorkingDir(osRoot *os.Root, osDir, relDir string) map[supplementKey]string {
	hashes := make(map[supplementKey]string)

	d, err := osRoot.Open(osDir)
	if err != nil {
		return hashes
	}
	entries, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return hashes
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		relPath := filepath.ToSlash(filepath.Join(relDir, entry.Name()))
		if !isSupplementFile(relPath) {
			continue
		}

		content, err := readFileInRoot(osRoot, filepath.Join(osDir, entry.Name()))
		if err != nil {
			continue
		}

		result, err := manifests.Parse(relPath, content)
		if err != nil || result == nil {
			continue
		}

		for _, dep := range result.Dependencies {
			if dep.Integrity != "" {
				hashes[supplementKey{dep.Name, dep.Version}] = dep.Integrity
			}
		}
	}

	return hashes
}

func copySnapshot(s Snapshot) Snapshot {
	if s == nil {
		return make(Snapshot)
	}
	result := make(Snapshot, len(s))
	for k, v := range s {
		result[k] = v
	}
	return result
}
