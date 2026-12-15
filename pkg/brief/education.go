package brief

// ClassEffect reuses the advisory vocabulary without assuming the
// vulnerable function executes or a specific privilege is available.
func ClassEffect(cwe string) (name, effect string) {
	class, _ := Classify([]string{cwe})
	if class == ClassUnknown {
		return "", ""
	}
	info := classes[class]
	return info.Name, info.Gives
}
