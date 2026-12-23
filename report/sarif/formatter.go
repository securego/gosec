package sarif

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/cwe"
	"github.com/securego/gosec/v2/issue"
)

// GenerateReport converts a gosec report into a SARIF report
func GenerateReport(rootPaths []string, data *gosec.ReportInfo) (*Report, error) {
	rules := []*ReportingDescriptor{}

	results := make([]*Result, 0, len(data.Issues))
	cweTaxa := []*ReportingDescriptor{}
	taxaByID := make(map[string]*ReportingDescriptor)
	ruleIndexes := make(map[string]int)

	for _, issue := range data.Issues {
		var taxon *ReportingDescriptor
		if issue.Cwe != nil {
			taxon = taxaByID[issue.Cwe.ID]
			if taxon == nil {
				weakness := cwe.Get(issue.Cwe.ID)
				if weakness == nil {
					weakness = issue.Cwe
				}
				taxon = parseSarifTaxon(weakness)
				taxaByID[issue.Cwe.ID] = taxon
				cweTaxa = append(cweTaxa, taxon)
			}
		}

		// Keep the first description for each rule; each result has its own message.
		if _, seen := ruleIndexes[issue.RuleID]; !seen {
			ruleIndexes[issue.RuleID] = len(rules)
			rules = append(rules, parseSarifRule(issue, taxon))
		}

		location, err := parseSarifLocation(issue, rootPaths)
		if err != nil {
			return nil, err
		}

		result := NewResult(
			issue.RuleID,
			0,
			getSarifLevel(issue.Severity.String()),
			issue.What,
			buildSarifSuppressions(issue.Suppressions),
			issue.Autofix,
		).WithLocations(location)

		results = append(results, result)
	}

	// Rebuild the indexes after sorting without reordering the results.
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	for i, rule := range rules {
		ruleIndexes[rule.ID] = i
	}
	for _, result := range results {
		result.RuleIndex = ruleIndexes[result.RuleID]
	}

	sort.SliceStable(cweTaxa, func(i, j int) bool { return cweTaxa[i].ID < cweTaxa[j].ID })

	tool := NewTool(buildSarifDriver(rules, data.GosecVersion))

	cweTaxonomy := buildCWETaxonomy(cweTaxa)

	run := NewRun(tool).
		WithTaxonomies(cweTaxonomy).
		WithResults(results...)

	return NewReport(Version, Schema).
		WithRuns(run), nil
}

// parseSarifRule return SARIF rule field struct
func parseSarifRule(i *issue.Issue, taxon *ReportingDescriptor) *ReportingDescriptor {
	cwe := issue.GetCweByRule(i.RuleID)
	name := i.RuleID
	if cwe != nil {
		name = cwe.Name
	}
	relationship := buildSarifReportingDescriptorRelationship(taxon)
	rule := &ReportingDescriptor{
		ID:               i.RuleID,
		Name:             name,
		ShortDescription: NewMultiformatMessageString(i.What),
		FullDescription:  NewMultiformatMessageString(i.What),
		Help: NewMultiformatMessageString(fmt.Sprintf("%s\nSeverity: %s\nConfidence: %s\n",
			i.What, i.Severity.String(), i.Confidence.String())),
		Properties: &PropertyBag{
			"tags":      []string{"security", i.Severity.String()},
			"precision": strings.ToLower(i.Confidence.String()),
		},
		DefaultConfiguration: &ReportingConfiguration{
			Level: getSarifLevel(i.Severity.String()),
		},
	}
	if relationship != nil {
		rule.Relationships = []*ReportingDescriptorRelationship{relationship}
	}
	return rule
}

func buildSarifReportingDescriptorRelationship(taxon *ReportingDescriptor) *ReportingDescriptorRelationship {
	if taxon == nil {
		return nil
	}
	return &ReportingDescriptorRelationship{
		Target: &ReportingDescriptorReference{
			ID:            taxon.ID,
			GUID:          taxon.GUID,
			ToolComponent: NewToolComponentReference(cwe.Acronym),
		},
		Kinds: []string{"superset"},
	}
}

func buildCWETaxonomy(taxa []*ReportingDescriptor) *ToolComponent {
	return NewToolComponent(cwe.Acronym, cwe.Version, cwe.InformationURI).
		WithReleaseDateUtc(cwe.ReleaseDateUtc).
		WithDownloadURI(cwe.DownloadURI).
		WithOrganization(cwe.Organization).
		WithShortDescription(NewMultiformatMessageString(cwe.Description)).
		WithIsComprehensive(true).
		WithLanguage("en").
		WithMinimumRequiredLocalizedDataSemanticVersion(cwe.Version).
		WithTaxa(taxa...)
}

func parseSarifTaxon(weakness *cwe.Weakness) *ReportingDescriptor {
	return &ReportingDescriptor{
		ID:               weakness.ID,
		GUID:             uuid3(weakness.SprintID()),
		HelpURI:          weakness.SprintURL(),
		FullDescription:  NewMultiformatMessageString(weakness.Description),
		ShortDescription: NewMultiformatMessageString(weakness.Name),
	}
}

func parseSemanticVersion(version string) string {
	if len(version) == 0 {
		return "devel"
	}
	if strings.HasPrefix(version, "v") {
		return version[1:]
	}
	return version
}

func buildSarifDriver(rules []*ReportingDescriptor, gosecVersion string) *ToolComponent {
	semanticVersion := parseSemanticVersion(gosecVersion)
	return NewToolComponent("gosec", gosecVersion, "https://github.com/securego/gosec/").
		WithSemanticVersion(semanticVersion).
		WithSupportedTaxonomies(NewToolComponentReference(cwe.Acronym)).
		WithRules(rules...)
}

func uuid3(value string) string {
	return uuid.NewMD5(uuid.Nil, []byte(value)).String()
}

// parseSarifLocation return SARIF location struct
func parseSarifLocation(i *issue.Issue, rootPaths []string) (*Location, error) {
	region, err := parseSarifRegion(i)
	if err != nil {
		return nil, err
	}
	artifactLocation := parseSarifArtifactLocation(i, rootPaths)
	return NewLocation(NewPhysicalLocation(artifactLocation, region)), nil
}

func parseSarifArtifactLocation(i *issue.Issue, rootPaths []string) *ArtifactLocation {
	var filePath string
	// Select the most specific root path which actually contains the file, so that the
	// emitted path does not depend on the order the root paths were given on the command line.
	// Normalize separators so Windows paths match and emitted URIs use forward slashes.
	file := strings.ReplaceAll(i.File, "\\", "/")
	longest := -1
	for _, rootPath := range rootPaths {
		root := strings.TrimSuffix(strings.ReplaceAll(rootPath, "\\", "/"), "/")
		if len(root) > longest && strings.HasPrefix(file, root+"/") {
			longest = len(root)
			filePath = file[len(root)+1:]
		}
	}
	return NewArtifactLocation(filePath)
}

func parseSarifRegion(i *issue.Issue) (*Region, error) {
	start, rest, hasEnd := strings.Cut(i.Line, "-")
	startLine, err := strconv.Atoi(start)
	if err != nil {
		return nil, err
	}
	endLine := startLine
	if hasEnd {
		end, _, _ := strings.Cut(rest, "-")
		endLine, err = strconv.Atoi(end)
		if err != nil {
			return nil, err
		}
	}
	col, err := strconv.Atoi(i.Col)
	if err != nil {
		return nil, err
	}
	var code strings.Builder
	line := startLine
	lineStart := strconv.Itoa(line) + ":"
	for codeLine := range strings.SplitSeq(i.Code, "\n") {
		if after, ok := strings.CutPrefix(codeLine, lineStart); ok {
			code.WriteString(strings.TrimSpace(after))
			if endLine > startLine {
				code.WriteByte('\n')
			}
			line++
			if line > endLine {
				break
			}
			lineStart = strconv.Itoa(line) + ":"
		}
	}
	snippet := NewArtifactContent(code.String())
	return NewRegion(startLine, endLine, col, col, "go").WithSnippet(snippet), nil
}

func getSarifLevel(s string) Level {
	switch s {
	case "LOW":
		return Warning
	case "MEDIUM":
		return Error
	case "HIGH":
		return Error
	default:
		return Note
	}
}

func buildSarifSuppressions(suppressions []issue.SuppressionInfo) []*Suppression {
	if len(suppressions) == 0 {
		return nil
	}
	sarifSuppressionList := make([]*Suppression, 0, len(suppressions))
	for _, s := range suppressions {
		sarifSuppressionList = append(sarifSuppressionList, NewSuppression(s.Kind, s.Justification))
	}
	return sarifSuppressionList
}
