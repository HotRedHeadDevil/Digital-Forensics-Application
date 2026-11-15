// Own YARA rules for forensic analysis.

rule test_marker {
    meta:
        description = "File contains the test marker FORENSIC-TEST-MARKER-7731"
        severity = "medium"
    strings:
        $marker = "FORENSIC-TEST-MARKER-7731"
    condition:
        $marker
}

rule project_with_test_password {
    meta:
        description = "File contains both the project name and a test password"
        severity = "high"
    strings:
        $project = "PROJEKT-ATLAS" nocase
        $password = "HESLO-TEST-"
    condition:
        $project and $password
}
