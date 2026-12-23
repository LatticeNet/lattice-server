package sshguard

import (
	"regexp"
	"slices"
	"strings"
)

// maskedPort stands for a port of a knock sequence in a plan that is shown.
const maskedPort = "*****"

// withheldPlan stands for a plan whose knock part could not be read, and so
// could not be masked with certainty.
const withheldPlan = planHeader + "\n\nThis plan carries a knock sequence that could not be read, so its text is withheld.\n"

var (
	sequenceLineRe = regexp.MustCompile(`(?m)^[ \t]*sequence[ \t]*=[ \t]*(.*)$`)
	portNumberRe   = regexp.MustCompile(`[0-9]+`)
	knockHeaderRe  = regexp.MustCompile(`(?m)^knock: true\r?$`)
)

// MaskKnockSequence returns the plan with every port of its knock sequences,
// the one being rotated out included, replaced wherever it stands: in
// knockd.conf and in the commands that show how to knock. Everything else is
// the plan's own text, so a reviewer sees what the apply does. A plan without a
// sequence comes back as it is.
//
// It reads the ports loosely, from any sequence line, so a plan an older
// renderer wrote is masked as well, and withholds a plan that says it knocks
// but shows no sequence line.
func MaskKnockSequence(plan string) string {
	var ports []string
	for _, line := range sequenceLineRe.FindAllStringSubmatch(plan, -1) {
		for _, port := range portNumberRe.FindAllString(line[1], -1) {
			if !slices.Contains(ports, port) {
				ports = append(ports, port)
			}
		}
	}
	if len(ports) == 0 {
		if hasFence(plan, fenceKnockd) || knockHeaderRe.MatchString(plan) {
			return withheldPlan
		}
		return plan
	}
	return regexp.MustCompile(`\b(?:`+strings.Join(ports, "|")+`)\b`).ReplaceAllString(plan, maskedPort)
}
