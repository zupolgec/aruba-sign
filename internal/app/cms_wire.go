package app

import (
	"bytes"
	"encoding/asn1"
)

// Called after bounded BER validation. Keep original TLV slices: normalisation
// must never repair bytes that the CMS signer was required to encode as DER.
func berChildren(wire []byte) ([][]byte, error) {
	if len(wire) < 2 || wire[0]&32 == 0 {
		return nil, fail(5, "cms", "struttura CMS non valida")
	}
	i := 1
	if wire[0]&31 == 31 {
		for ; i < len(wire) && wire[i]&128 != 0; i++ {
		}
		i++
	}
	if i >= len(wire) {
		return nil, fail(5, "cms", "struttura CMS troncata")
	}
	length := wire[i]
	i++
	end := len(wire)
	if length == 128 {
		end -= 2
	} else if length > 128 {
		i += int(length & 127)
	}
	var children [][]byte
	for i < end {
		next, e := berEnd(wire, i, 0)
		if e != nil || next > end {
			return nil, fail(5, "cms", "struttura CMS non valida")
		}
		children = append(children, wire[i:next])
		i = next
	}
	if i != end {
		return nil, fail(5, "cms", "struttura CMS non valida")
	}
	return children, nil
}

func validateCMSWire(wire []byte, depth int) error {
	if depth > 8 {
		return fail(5, "depth", "troppi contenitori CMS annidati")
	}
	outer, e := berChildren(wire)
	if e != nil || len(outer) != 2 {
		return fail(5, "cms", "ContentInfo CMS non valido")
	}
	explicit, e := berChildren(outer[1])
	if e != nil || len(explicit) != 1 {
		return fail(5, "cms", "SignedData CMS non valido")
	}
	sd, e := berChildren(explicit[0])
	if e != nil || len(sd) < 4 {
		return fail(5, "cms", "SignedData CMS non valido")
	}
	signers, e := berChildren(sd[len(sd)-1])
	if e != nil {
		return e
	}
	for _, signer := range signers {
		if e := validateSignerWire(signer, depth); e != nil {
			return e
		}
	}
	return nil
}

func validateSignerWire(wire []byte, depth int) error {
	if depth > 8 {
		return fail(5, "depth", "troppe controfirme annidate")
	}
	fields, e := berChildren(wire)
	if e != nil || len(fields) < 5 {
		return fail(5, "cms", "SignerInfo non valido")
	}
	if fields[3][0] == 0xa0 {
		var attrs []cmsAttribute
		if rest, e := asn1.UnmarshalWithParams(fields[3], &attrs, "tag:0"); e != nil || len(rest) != 0 {
			return fail(5, "signed_attributes", "signed attributes devono essere DER")
		}
		der := mustASNSet(attrs)
		der[0] = 0xa0
		if !bytes.Equal(der, fields[3]) {
			return fail(5, "signed_attributes", "signed attributes non canonici sul file")
		}
	}
	last := fields[len(fields)-1]
	if last[0] != 0xa1 {
		return nil
	}
	unsigned, e := berChildren(last)
	if e != nil {
		return e
	}
	for _, attribute := range unsigned {
		parts, e := berChildren(attribute)
		if e != nil || len(parts) != 2 {
			return fail(5, "cms", "attributo unsigned non valido")
		}
		var oid asn1.ObjectIdentifier
		if _, e := asn1.Unmarshal(parts[0], &oid); e != nil {
			return e
		}
		if !oid.Equal(oidCounter) && !oid.Equal(oidTimestamp) {
			continue
		}
		values, e := berChildren(parts[1])
		if e != nil {
			return e
		}
		for _, value := range values {
			if oid.Equal(oidCounter) {
				e = validateSignerWire(value, depth+1)
			} else {
				e = validateCMSWire(value, depth+1)
			}
			if e != nil {
				return e
			}
		}
	}
	return nil
}
