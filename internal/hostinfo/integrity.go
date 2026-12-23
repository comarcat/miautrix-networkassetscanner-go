package hostinfo

func integrityLevelFromRID(rid uint32) string {
	switch {
	case rid >= 0x4000:
		return "system"
	case rid >= 0x3000:
		return "high"
	case rid >= 0x2000:
		return "medium"
	default:
		return "low"
	}
}
