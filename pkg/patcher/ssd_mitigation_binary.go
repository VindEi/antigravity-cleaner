package patcher

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	ssdPageSizeOld = "PRAGMA page_size = 32768"
	ssdPageSizeNew = "PRAGMA page_size =  4096"

	origStreamerNs    uint64 = 150_000_000   // 150ms (0x08f0d180)
	patchedStreamerNs uint64 = 2_000_000_000 // 2s    (0x77359400)

	origTickerNs    uint64 = 1_000_000_000 // 1s          (0x3b9aca00)
	patchedTickerNs uint64 = 0x2_540c_0000 // ~10.000007s (2-instruction exact ARM64 immediate)
)

var ssdBinaryTargetFuncs = []string{
	"dbtrajectory.setPageSizeAndWAL",
	"tools.(*RunCommandTool).Execute",
	"tools.(*runningCommand).waitInBackground",
	"time.NewTicker",
}

// SSDBinarySiteResult records the inspection/patch result of a single SSD write-mitigation site.
type SSDBinarySiteResult struct {
	Name   string
	Status string // "unpatched", "patched", "skipped"
	Offset int
	Reason string
}

// AnalyzeBinarySSDMitigationInBytes performs a read-only inspection of SSD write-amplification
// mitigation sites in a Go binary without modifying data.
func AnalyzeBinarySSDMitigationInBytes(data []byte) ([]SSDBinarySiteResult, error) {
	slices, err := inspectBinarySlices(data, ssdBinaryTargetFuncs)
	if err != nil {
		return nil, nil
	}

	var results []SSDBinarySiteResult
	for _, s := range slices {
		if fn, ok := s.Funcs["dbtrajectory.setPageSizeAndWAL"]; ok {
			results = append(results, patchSqlitePageSizeSite(data, s, fn, false))
		}
		if fn, ok := s.Funcs["tools.(*RunCommandTool).Execute"]; ok {
			results = append(results, patchCommandStreamerSite(data, s, fn, false))
		}
		if fn, ok := s.Funcs["tools.(*runningCommand).waitInBackground"]; ok {
			if tickerFn, okT := s.Funcs["time.NewTicker"]; okT {
				results = append(results, patchTaskLogTickerSite(data, s, fn, tickerFn, false))
			}
		}
	}
	return results, nil
}

// PatchBinarySSDMitigationInBytes applies best-effort, self-retiring SSD write-amplification
// mitigations directly in a Go binary's bytes (ELF64 / PE32+ / Mach-O, amd64 & arm64):
//  1. dbtrajectory.setPageSizeAndWAL: "PRAGMA page_size = 32768" -> "PRAGMA page_size =  4096"
//  2. tools.(*RunCommandTool).Execute: commandOutputStreamer interval 150ms -> 2s
//  3. tools.(*runningCommand).waitInBackground: time.NewTicker 1s -> ~10s (where present)
//
// Each site requires a unique 1-of-1 structural match and skips cleanly when absent or refactored.
func PatchBinarySSDMitigationInBytes(data []byte) ([]byte, []SSDBinarySiteResult, bool, error) {
	slices, err := inspectBinarySlices(data, ssdBinaryTargetFuncs)
	if err != nil {
		return nil, nil, false, nil
	}

	out := make([]byte, len(data))
	copy(out, data)
	changed := false
	var results []SSDBinarySiteResult

	for _, s := range slices {
		if fn, ok := s.Funcs["dbtrajectory.setPageSizeAndWAL"]; ok {
			res := patchSqlitePageSizeSite(out, s, fn, true)
			if res.Status == "unpatched" {
				changed = true
			}
			results = append(results, res)
		}

		if fn, ok := s.Funcs["tools.(*RunCommandTool).Execute"]; ok {
			res := patchCommandStreamerSite(out, s, fn, true)
			if res.Status == "unpatched" {
				changed = true
			}
			results = append(results, res)
		}

		if fn, ok := s.Funcs["tools.(*runningCommand).waitInBackground"]; ok {
			if tickerFn, okT := s.Funcs["time.NewTicker"]; okT {
				res := patchTaskLogTickerSite(out, s, fn, tickerFn, true)
				if res.Status == "unpatched" {
					changed = true
				}
				results = append(results, res)
			}
		}
	}

	if changed && len(slices) > 0 && slices[0].Format == FormatPE32 {
		out = fixupPEChecksum(out)
	}
	return out, results, changed, nil
}

// SummarizeSSDBinaryResults formats SSD binary mitigation sites matching wantStatus ("unpatched" or "patched").
func SummarizeSSDBinaryResults(results []SSDBinarySiteResult, wantStatus string) string {
	var names []string
	for _, r := range results {
		if r.Status == wantStatus {
			names = append(names, fmt.Sprintf("%s@0x%x", r.Name, r.Offset))
		}
	}
	return strings.Join(names, ", ")
}

func fileOffsetToSliceVA(s BinarySlice, fileOff int) uint64 {
	return s.TextVA + uint64(fileOff-s.TextOffset)
}

func sliceVAToFileOffset(s BinarySlice, va uint64) int {
	return s.TextOffset + int(int64(va)-int64(s.TextVA))
}

func patchSqlitePageSizeSite(buf []byte, s BinarySlice, fn FuncRange, apply bool) SSDBinarySiteResult {
	oldBytes := []byte(ssdPageSizeOld)
	newBytes := []byte(ssdPageSizeNew)
	fnStart := maxInt(s.SliceOffset, fn.Start)
	fnEnd := minInt(s.SliceOffset+s.SliceSize, fn.End)

	type hit struct {
		status string
		strOff int
	}
	var hits []hit
	seenStrOff := make(map[int]bool)

	switch s.Arch {
	case ArchAMD64:
		for off := fnStart; off+7 <= fnEnd; off++ {
			// REX.W (0x48/0x4c) LEA reg, [rip + disp32] (8d modrm where (modrm & 0xc7) == 0x05)
			if (buf[off] == 0x48 || buf[off] == 0x4c) && buf[off+1] == 0x8d && (buf[off+2]&0xc7) == 0x05 {
				disp := int32(binary.LittleEndian.Uint32(buf[off+3 : off+7]))
				targetVA := uint64(int64(fileOffsetToSliceVA(s, off)) + 7 + int64(disp))
				strOff := sliceVAToFileOffset(s, targetVA)
				if strOff < 0 || strOff+len(oldBytes) > len(buf) || seenStrOff[strOff] {
					continue
				}
				sl := buf[strOff : strOff+len(oldBytes)]
				if bytes.Equal(sl, oldBytes) {
					seenStrOff[strOff] = true
					hits = append(hits, hit{status: "unpatched", strOff: strOff})
				} else if bytes.Equal(sl, newBytes) {
					seenStrOff[strOff] = true
					hits = append(hits, hit{status: "patched", strOff: strOff})
				}
			}
		}
	case ArchARM64:
		for off := fnStart; off+8 <= fnEnd; off += 4 {
			w0 := binary.LittleEndian.Uint32(buf[off : off+4])
			w1 := binary.LittleEndian.Uint32(buf[off+4 : off+8])
			targetVA, ok := decodeArm64AdrpAddVA(w0, w1, fileOffsetToSliceVA(s, off))
			if !ok {
				continue
			}
			strOff := sliceVAToFileOffset(s, targetVA)
			if strOff < 0 || strOff+len(oldBytes) > len(buf) || seenStrOff[strOff] {
				continue
			}
			sl := buf[strOff : strOff+len(oldBytes)]
			if bytes.Equal(sl, oldBytes) {
				seenStrOff[strOff] = true
				hits = append(hits, hit{status: "unpatched", strOff: strOff})
			} else if bytes.Equal(sl, newBytes) {
				seenStrOff[strOff] = true
				hits = append(hits, hit{status: "patched", strOff: strOff})
			}
		}
	}

	if len(hits) != 1 {
		return SSDBinarySiteResult{Name: "sqlitePageSize", Status: "skipped", Reason: "no_unique_match"}
	}
	// Extra safety: only mutate the literal in-place if it appears uniquely across the binary
	// so unrelated constants/logs cannot be affected.
	if hits[0].status == "unpatched" {
		if bytes.Count(buf, oldBytes) != 1 {
			return SSDBinarySiteResult{Name: "sqlitePageSize", Status: "skipped", Reason: "shared_literal"}
		}
		if apply {
			copy(buf[hits[0].strOff:hits[0].strOff+len(newBytes)], newBytes)
		}
	}
	return SSDBinarySiteResult{Name: "sqlitePageSize", Status: hits[0].status, Offset: hits[0].strOff}
}

func patchCommandStreamerSite(buf []byte, s BinarySlice, fn FuncRange, apply bool) SSDBinarySiteResult {
	fnStart := maxInt(s.SliceOffset, fn.Start)
	fnEnd := minInt(s.SliceOffset+s.SliceSize, fn.End)

	type hit struct {
		status string
		off    int
		rd     uint32
		immOff int
	}
	var hits []hit

	switch s.Arch {
	case ArchAMD64:
		// Look for `mov qword ptr [reg + disp8], imm32` (48 c7 40..47 disp8 imm32) with 150ms / 2s,
		// or `49 c7 ...` (REX.WB).
		for off := fnStart; off+8 <= fnEnd; off++ {
			if (buf[off] == 0x48 || buf[off] == 0x49) && buf[off+1] == 0xc7 {
				modrm := buf[off+2]
				mod := (modrm >> 6) & 3
				reg := (modrm >> 3) & 7
				rm := modrm & 7
				if reg != 0 {
					continue
				}
				var immOff int
				if mod == 1 && rm != 4 {
					immOff = off + 4
				} else if mod == 2 && rm != 4 {
					immOff = off + 7
				} else {
					continue
				}
				if immOff+4 > fnEnd {
					continue
				}
				imm := uint64(binary.LittleEndian.Uint32(buf[immOff : immOff+4]))
				if imm == origStreamerNs {
					hits = append(hits, hit{status: "unpatched", off: off, immOff: immOff})
				} else if imm == patchedStreamerNs {
					hits = append(hits, hit{status: "patched", off: off, immOff: immOff})
				}
			}
		}
		if len(hits) != 1 {
			return SSDBinarySiteResult{Name: "commandStreamerInterval", Status: "skipped", Reason: "no_unique_match"}
		}
		if apply && hits[0].status == "unpatched" {
			binary.LittleEndian.PutUint32(buf[hits[0].immOff:hits[0].immOff+4], uint32(patchedStreamerNs))
		}
		return SSDBinarySiteResult{Name: "commandStreamerInterval", Status: hits[0].status, Offset: hits[0].immOff}

	case ArchARM64:
		for off := fnStart; off+12 <= fnEnd; off += 4 {
			w0 := binary.LittleEndian.Uint32(buf[off : off+4])
			w1 := binary.LittleEndian.Uint32(buf[off+4 : off+8])
			w2 := binary.LittleEndian.Uint32(buf[off+8 : off+12])
			rd, val, ok := decodeArm64MovzMovk64(w0, w1)
			if !ok || !isArm64Str64UnsignedOffset(w2, rd) {
				continue
			}
			if val == origStreamerNs {
				hits = append(hits, hit{status: "unpatched", off: off, rd: rd})
			} else if val == patchedStreamerNs {
				hits = append(hits, hit{status: "patched", off: off, rd: rd})
			}
		}
		if len(hits) != 1 {
			return SSDBinarySiteResult{Name: "commandStreamerInterval", Status: "skipped", Reason: "no_unique_match"}
		}
		if apply && hits[0].status == "unpatched" {
			binary.LittleEndian.PutUint32(buf[hits[0].off:hits[0].off+4], encodeArm64Movz64(hits[0].rd, 0x9400, 0))
			binary.LittleEndian.PutUint32(buf[hits[0].off+4:hits[0].off+8], encodeArm64Movk64(hits[0].rd, 0x7735, 1))
		}
		return SSDBinarySiteResult{Name: "commandStreamerInterval", Status: hits[0].status, Offset: hits[0].off}
	}

	return SSDBinarySiteResult{Name: "commandStreamerInterval", Status: "skipped", Reason: "unsupported_arch"}
}

func patchTaskLogTickerSite(buf []byte, s BinarySlice, waitFn, tickerFn FuncRange, apply bool) SSDBinarySiteResult {
	fnStart := maxInt(s.SliceOffset, waitFn.Start)
	fnEnd := minInt(s.SliceOffset+s.SliceSize, waitFn.End)

	type hit struct {
		status string
		off    int
		immOff int
	}
	var hits []hit

	switch s.Arch {
	case ArchAMD64:
		// Match `mov eax, 1_000_000_000` (b8 <imm32>) or `movabs rax, ...` (48 b8 <imm64>) closely followed by `call time.NewTicker`.
		for off := fnStart; off+10 <= fnEnd; off++ {
			if buf[off] == 0xb8 && off+5 <= fnEnd {
				imm := uint64(binary.LittleEndian.Uint32(buf[off+1 : off+5]))
				if (imm == origTickerNs || imm == uint64(4_000_000_000)) && hasX64CallTargetNear(buf, off+5, minInt(fnEnd, off+24), s, tickerFn.Start) {
					// 32-bit mov cannot encode 0x2540c0000 (> 4GB); replace with 4s (0xee6b2800 < 4GB)
					st := "unpatched"
					if imm == uint64(4_000_000_000) {
						st = "patched"
					}
					hits = append(hits, hit{status: st, off: off, immOff: off + 1})
				}
			} else if buf[off] == 0x48 && buf[off+1] == 0xb8 && off+10 <= fnEnd {
				imm := binary.LittleEndian.Uint64(buf[off+2 : off+10])
				if (imm == origTickerNs || imm == patchedTickerNs) && hasX64CallTargetNear(buf, off+10, minInt(fnEnd, off+24), s, tickerFn.Start) {
					st := "unpatched"
					if imm == patchedTickerNs {
						st = "patched"
					}
					hits = append(hits, hit{status: st, off: off, immOff: off + 2})
				}
			}
		}
		if len(hits) != 1 {
			return SSDBinarySiteResult{Name: "taskLogTicker", Status: "skipped", Reason: "no_unique_match"}
		}
		if apply && hits[0].status == "unpatched" {
			if buf[hits[0].off] == 0xb8 {
				binary.LittleEndian.PutUint32(buf[hits[0].immOff:hits[0].immOff+4], 4_000_000_000)
			} else {
				binary.LittleEndian.PutUint64(buf[hits[0].immOff:hits[0].immOff+8], patchedTickerNs)
			}
		}
		return SSDBinarySiteResult{Name: "taskLogTicker", Status: hits[0].status, Offset: hits[0].immOff}

	case ArchARM64:
		for off := fnStart; off+12 <= fnEnd; off += 4 {
			w0 := binary.LittleEndian.Uint32(buf[off : off+4])
			w1 := binary.LittleEndian.Uint32(buf[off+4 : off+8])
			w2 := binary.LittleEndian.Uint32(buf[off+8 : off+12])
			target, ok := decodeArm64BlTarget(w2, off+8)
			if !ok || target != tickerFn.Start {
				continue
			}
			rd, val, ok := decodeArm64MovzMovk64(w0, w1)
			if !ok || rd != 0 {
				continue
			}
			if val == origTickerNs {
				hits = append(hits, hit{status: "unpatched", off: off})
			} else if val == patchedTickerNs {
				hits = append(hits, hit{status: "patched", off: off})
			}
		}
		if len(hits) != 1 {
			return SSDBinarySiteResult{Name: "taskLogTicker", Status: "skipped", Reason: "no_unique_match"}
		}
		if apply && hits[0].status == "unpatched" {
			binary.LittleEndian.PutUint32(buf[hits[0].off:hits[0].off+4], encodeArm64Movz64(0, 0x540c, 1))
			binary.LittleEndian.PutUint32(buf[hits[0].off+4:hits[0].off+8], encodeArm64Movk64(0, 0x0002, 2))
		}
		return SSDBinarySiteResult{Name: "taskLogTicker", Status: hits[0].status, Offset: hits[0].off}
	}

	return SSDBinarySiteResult{Name: "taskLogTicker", Status: "skipped", Reason: "unsupported_arch"}
}

func hasX64CallTargetNear(buf []byte, start, end int, s BinarySlice, targetOff int) bool {
	targetVA := fileOffsetToSliceVA(s, targetOff)
	for off := start; off+5 <= end; off++ {
		if buf[off] != 0xe8 {
			continue
		}
		disp := int32(binary.LittleEndian.Uint32(buf[off+1 : off+5]))
		destVA := uint64(int64(fileOffsetToSliceVA(s, off)) + 5 + int64(disp))
		if destVA == targetVA {
			return true
		}
	}
	return false
}

func encodeArm64Movz64(rd, imm16, hw uint32) uint32 {
	return 0xd2800000 | ((hw & 3) << 21) | ((imm16 & 0xffff) << 5) | (rd & 0x1f)
}

func encodeArm64Movk64(rd, imm16, hw uint32) uint32 {
	return 0xf2800000 | ((hw & 3) << 21) | ((imm16 & 0xffff) << 5) | (rd & 0x1f)
}

func decodeArm64MovzMovk64(w1, w2 uint32) (rd uint32, val uint64, ok bool) {
	if ((w1 >> 23) & 0x1ff) != 0x1a5 {
		return 0, 0, false
	}
	if ((w2 >> 23) & 0x1ff) != 0x1e5 {
		return 0, 0, false
	}
	rd1 := w1 & 0x1f
	rd2 := w2 & 0x1f
	hw1 := (w1 >> 21) & 3
	hw2 := (w2 >> 21) & 3
	if rd1 != rd2 || hw1 == hw2 {
		return 0, 0, false
	}
	imm1 := uint64((w1 >> 5) & 0xffff)
	imm2 := uint64((w2 >> 5) & 0xffff)
	return rd1, (imm1 << (hw1 * 16)) | (imm2 << (hw2 * 16)), true
}

func isArm64Str64UnsignedOffset(word, expectedRt uint32) bool {
	return (word&0xffc00000) == 0xf9000000 && (word&0x1f) == expectedRt
}

func decodeArm64BlTarget(word uint32, instrOff int) (int, bool) {
	if ((word >> 26) & 0x3f) != 0x25 {
		return 0, false
	}
	imm26 := int32(word & 0x03ffffff)
	if imm26&0x02000000 != 0 {
		imm26 -= 0x04000000
	}
	return instrOff + int(imm26)*4, true
}

func decodeArm64AdrpAddVA(wAdrp, wAdd uint32, instrVA uint64) (uint64, bool) {
	if (wAdrp & 0x9f000000) != 0x90000000 {
		return 0, false
	}
	if (wAdd & 0xff800000) != 0x91000000 {
		return 0, false
	}
	rd1 := wAdrp & 0x1f
	rn2 := (wAdd >> 5) & 0x1f
	rd2 := wAdd & 0x1f
	if rd1 != rn2 || rd1 != rd2 {
		return 0, false
	}
	immlo := (wAdrp >> 29) & 0x3
	immhi := (wAdrp >> 5) & 0x7ffff
	imm21 := int64((immhi << 2) | immlo)
	if imm21&0x100000 != 0 {
		imm21 -= 0x200000
	}
	pageVA := (instrVA & ^uint64(0xfff)) + uint64(imm21<<12)
	imm12 := uint64((wAdd >> 10) & 0xfff)
	shift := uint(0)
	if (wAdd>>22)&1 != 0 {
		shift = 12
	}
	return pageVA + (imm12 << shift), true
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
