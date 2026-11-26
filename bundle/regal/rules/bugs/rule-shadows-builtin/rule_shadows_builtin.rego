# METADATA
# description: Rule name shadows built-in
# related_resources:
#   - description: documentation
#     ref: https://www.openpolicyagent.org/projects/regal/rules/bugs/rule-shadows-builtin
package regal.rules.bugs["rule-shadows-builtin"]

import data.regal.ast
import data.regal.result

report contains violation if {
	some name, rules in ast.rules_by_name

	name in ast.builtin_namespaces

	some rule in rules

	violation := result.fail(rego.metadata.chain(), result.location(rule.head.ref))
}
