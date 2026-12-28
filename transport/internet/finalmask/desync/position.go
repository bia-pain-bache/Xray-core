package desync

import (
	"strconv"
	"strings"

	"github.com/xtls/xray-core/common/errors"
)

type anchor uint8

const (
	anchorStart anchor = iota
	anchorEnd
	anchorMiddle
	anchorSNIStart
	anchorSNIMiddle
	anchorSNIEnd
)

type position struct {
	offset int
	anchor anchor
}

// parsePosition parses an absolute or SNI-relative split position.
//
// Absolute positions are byte offsets from the start of the first write. A negative absolute
// position counts back from its end. SNI-relative positions use the ByeDPI notation: an optional
// offset followed by +s (SNI start), +sm (SNI middle), or +se (SNI end). The shorthand +m and +e
// are accepted for the SNI middle and end. ByeDPI's +n, +nm, and +ne forms select the start,
// middle, and end of the whole first write. The offset defaults to zero when omitted.
func parsePosition(value string) (position, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		value = DefaultPosition
	}
	base, suffix, relative := strings.Cut(value, "+")
	offset := 0
	if base != "" {
		parsed, err := strconv.Atoi(base)
		if err != nil {
			return position{}, errors.New("desync: invalid position ", value).Base(err)
		}
		offset = parsed
	}
	if !relative {
		if base == "" {
			return position{}, errors.New("desync: empty position")
		}
		if offset < 0 {
			return position{offset: offset, anchor: anchorEnd}, nil
		}
		return position{offset: offset, anchor: anchorStart}, nil
	}
	switch strings.ToLower(suffix) {
	case "s":
		return position{offset: offset, anchor: anchorSNIStart}, nil
	case "m", "sm":
		return position{offset: offset, anchor: anchorSNIMiddle}, nil
	case "e", "se":
		return position{offset: offset, anchor: anchorSNIEnd}, nil
	case "n":
		return position{offset: offset, anchor: anchorStart}, nil
	case "nm":
		return position{offset: offset, anchor: anchorMiddle}, nil
	case "ne":
		return position{offset: offset, anchor: anchorEnd}, nil
	default:
		return position{}, errors.New("desync: unsupported position suffix ", suffix)
	}
}

// ValidatePosition reports whether value is a valid split position.
func ValidatePosition(value string) error {
	_, err := parsePosition(value)
	return err
}

func (p position) resolve(payload []byte) (int, error) {
	var offset int
	switch p.anchor {
	case anchorStart:
		offset = p.offset
	case anchorEnd:
		offset = len(payload) + p.offset
	case anchorMiddle:
		offset = len(payload)/2 + p.offset
	case anchorSNIStart, anchorSNIMiddle, anchorSNIEnd:
		sni, err := clientHelloSNI(payload)
		if err != nil {
			return 0, err
		}
		offset = sni.start + p.offset
		switch p.anchor {
		case anchorSNIMiddle:
			offset += sni.length / 2
		case anchorSNIEnd:
			offset += sni.length
		}
	}
	if offset < 0 || offset >= len(payload) {
		return 0, errors.New("desync: split position ", offset, " is outside the first write of ", len(payload), " bytes")
	}
	return offset, nil
}
