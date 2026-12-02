package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// vault maps sensitive values to placeholders and back. It lives in process
// memory only: values are never written to disk. Placeholders are an HMAC of
// the value under a key persisted next to CPA, so the same value renders the
// same placeholder across requests and restarts, which keeps provider prompt
// caches warm.
type vault struct {
	format *placeholderFormat
	key    []byte

	clock atomic.Int64

	mu            sync.RWMutex
	maxEntries    int
	minLiteral    int
	byValue       map[string]*vaultEntry
	byPlaceholder map[string]*vaultEntry

	// Literal index: every value at least minLiteral bytes long, bucketed by
	// its first four bytes, behind a 64-bit-word bloom-style bitset.
	buckets map[uint32][]*vaultEntry
	bits    []uint64
	indexed int
}

type vaultEntry struct {
	value       string
	placeholder string
	typ         string
	lastSeen    atomic.Int64
}

const vaultBitsLog2 = 18

func newVault(format *placeholderFormat, key []byte, maxEntries, minLiteral int) *vault {
	if minLiteral < 4 {
		minLiteral = 4
	}
	return &vault{
		format:        format,
		key:           key,
		maxEntries:    maxEntries,
		minLiteral:    minLiteral,
		byValue:       make(map[string]*vaultEntry, 256),
		byPlaceholder: make(map[string]*vaultEntry, 256),
		buckets:       make(map[uint32][]*vaultEntry, 256),
		bits:          make([]uint64, 1<<(vaultBitsLog2-6)),
	}
}

func (v *vault) minLiteralBytes() int {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.minLiteral
}

// reconfigure updates capacity and literal-index thresholds in place so
// existing placeholder mappings survive hot-reloads.
func (v *vault) reconfigure(maxEntries, minLiteral int) {
	if minLiteral < 4 {
		minLiteral = 4
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.maxEntries = maxEntries
	if v.minLiteral != minLiteral {
		v.minLiteral = minLiteral
		v.rebuildIndexLocked()
	}
	if v.maxEntries > 0 && len(v.byValue) > v.maxEntries {
		v.evictLocked(0)
	}
}

func (v *vault) rebuildIndexLocked() {
	clear(v.buckets)
	clear(v.bits)
	v.indexed = 0
	for _, e := range v.byValue {
		if len(e.value) >= v.minLiteral {
			k := loadUint32LE(e.value)
			v.buckets[k] = append(v.buckets[k], e)
			h := bitHash(k)
			v.bits[h>>6] |= 1 << (h & 63)
			v.indexed++
		}
	}
}

func loadUint32LE(s string) uint32 {
	return uint32(s[0]) | uint32(s[1])<<8 | uint32(s[2])<<16 | uint32(s[3])<<24
}

// loadOrCreateKey reads the HMAC key from dir, creating it atomically on first
// use. The key only makes placeholders stable; losing it costs one prompt-cache
// miss per conversation, never a secret.
func loadOrCreateKey(dir string) ([]byte, error) {
	path := filepath.Join(dir, "placeholder.key")
	if raw, err := os.ReadFile(path); err == nil {
		if len(raw) < 32 {
			return nil, fmt.Errorf("placeholder key %s is truncated", path)
		}
		return raw[:32], nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".placeholder.key.*")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return nil, err
	}
	if _, err := tmp.Write(key); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Link(tmpPath, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			raw, errRead := os.ReadFile(path)
			if errRead != nil {
				return nil, errRead
			}
			if len(raw) < 32 {
				return nil, fmt.Errorf("placeholder key %s is truncated", path)
			}
			return raw[:32], nil
		}
		// Fallback for filesystems that do not support hard links.
		if errRename := os.Rename(tmpPath, path); errRename != nil {
			return nil, errRename
		}
	}
	return key, nil
}

func ephemeralKey() []byte {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return key
}

// put returns the placeholder for value, registering it on first sight.
func (v *vault) put(value, typ string) string {
	ph, _ := v.putEntry(value, typ)
	return ph
}

// putEntry returns the placeholder and detached stored value, cloning value on
// insert so vault entries never pin backing buffers of large request bodies.
func (v *vault) putEntry(value, typ string) (placeholder, stored string) {
	tick := v.clock.Add(1)
	v.mu.RLock()
	if e := v.byValue[value]; e != nil {
		e.lastSeen.Store(tick)
		placeholder, stored = e.placeholder, e.value
		v.mu.RUnlock()
		return placeholder, stored
	}
	v.mu.RUnlock()

	v.mu.Lock()
	defer v.mu.Unlock()
	if e := v.byValue[value]; e != nil {
		e.lastSeen.Store(tick)
		return e.placeholder, e.value
	}
	if v.maxEntries > 0 && len(v.byValue) >= v.maxEntries {
		v.evictLocked(1)
	}
	stored = strings.Clone(value)
	for salt := 0; ; salt++ {
		placeholder = v.format.render(v.key, stored, typ, salt)
		if v.byPlaceholder[placeholder] == nil {
			break
		}
	}
	e := &vaultEntry{value: stored, placeholder: placeholder, typ: typ}
	e.lastSeen.Store(tick)
	v.byValue[stored] = e
	v.byPlaceholder[placeholder] = e
	if len(stored) >= v.minLiteral {
		k := loadUint32LE(stored)
		v.buckets[k] = append(v.buckets[k], e)
		h := bitHash(k)
		v.bits[h>>6] |= 1 << (h & 63)
		v.indexed++
	}
	return placeholder, stored
}

// lookup resolves a placeholder to its value.
func (v *vault) lookup(placeholder string) (string, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if e := v.byPlaceholder[placeholder]; e != nil {
		e.lastSeen.Store(v.clock.Add(1))
		return e.value, true
	}
	return "", false
}

func (v *vault) size() int {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.byValue)
}

// evictLocked drops the least recently seen entries to keep size within
// maxEntries minus reserve, plus a 10% headroom batch.
func (v *vault) evictLocked(reserve int) {
	entries := make([]*vaultEntry, 0, len(v.byValue))
	for _, e := range v.byValue {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].lastSeen.Load() < entries[j].lastSeen.Load() })
	target := v.maxEntries - reserve - v.maxEntries/10
	if target < 0 {
		target = 0
	}
	drop := len(entries) - target
	if drop <= 0 {
		return
	}
	for _, e := range entries[:min(drop, len(entries))] {
		delete(v.byValue, e.value)
		delete(v.byPlaceholder, e.placeholder)
		if len(e.value) >= v.minLiteral {
			k := loadUint32LE(e.value)
			bucket := v.buckets[k]
			for i := range bucket {
				if bucket[i] == e {
					last := len(bucket) - 1
					copy(bucket[i:], bucket[i+1:])
					bucket[last] = nil
					bucket = bucket[:last]
					break
				}
			}
			if len(bucket) == 0 {
				delete(v.buckets, k)
			} else {
				v.buckets[k] = bucket
			}
			v.indexed--
		}
	}
	clear(v.bits)
	for k := range v.buckets {
		h := bitHash(k)
		v.bits[h>>6] |= 1 << (h & 63)
	}
}

func bitHash(k uint32) uint32 {
	return (k * 2654435761) >> (32 - vaultBitsLog2)
}

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// literalMatch is one occurrence of an already known value.
type literalMatch struct {
	start, end  int
	placeholder string
	value       string
}

// hasLiterals reports whether any value is long enough for the literal pass.
func (v *vault) hasLiterals() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.indexed > 0
}

// literalBoundaryMin is the key length from which a literal match no longer
// needs word boundaries: the model writes `-p<placeholder>` or `Bearer<ph>`
// just as often as it writes the value on its own.
const literalBoundaryMin = 8

// literalMatches finds known values in text that the detectors did not flag
// here, e.g. a password the model wrote into a command after it was restored.
// Without this pass such a value would go upstream in clear text. Short
// values and structured types (IPs, phones, emails) must sit on word
// boundaries; matches never overlap skip (sorted, disjoint).
func (v *vault) literalMatches(text string, skip []interval, dst []literalMatch, keep func(value, typ string) bool) []literalMatch {
	if len(text) < 4 {
		return dst
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.indexed == 0 || len(text) < v.minLiteral {
		return dst
	}
	minLit := v.minLiteral
	bits := v.bits
	buckets := v.buckets
	var tick int64

	scanSegment := func(segStart, segEnd int) {
		if segEnd-segStart < minLit {
			return
		}
		limit := segEnd - minLit
		i := segStart
		w := loadUint32LE(text[i : i+4])
		for {
			h := bitHash(w)
			if bits[h>>6]&(1<<(h&63)) != 0 {
				if bucket := buckets[w]; len(bucket) > 0 {
					midWord := i > 0 && isWordByte(text[i-1]) && isWordByte(text[i])
					var best *vaultEntry
					for _, e := range bucket {
						n := len(e.value)
						if n > segEnd-i || text[i:i+n] != e.value {
							continue
						}
						if keep != nil && !keep(e.value, e.typ) {
							continue
						}
						end := i + n
						strict := e.typ != typeKey || n < literalBoundaryMin
						if strict && (midWord || end < len(text) && isWordByte(text[end]) && isWordByte(text[end-1])) {
							continue
						}
						if best == nil || n > len(best.value) {
							best = e
						}
					}
					if best != nil {
						if tick == 0 {
							tick = v.clock.Add(1)
						}
						best.lastSeen.Store(tick)
						dst = append(dst, literalMatch{
							start:       i,
							end:         i + len(best.value),
							placeholder: best.placeholder,
							value:       best.value,
						})
						i += len(best.value)
						if i > limit {
							return
						}
						w = loadUint32LE(text[i : i+4])
						continue
					}
				}
			}
			i++
			if i > limit {
				return
			}
			w = (w >> 8) | uint32(text[i+3])<<24
		}
	}

	pos := 0
	for _, iv := range skip {
		if iv.start > pos {
			scanSegment(pos, min(iv.start, len(text)))
		}
		if iv.end > pos {
			pos = iv.end
		}
	}
	if pos < len(text) {
		scanSegment(pos, len(text))
	}
	return dst
}
