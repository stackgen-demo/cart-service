package cicd.frontend

default allow = false

# ✅ Allow if frontend pipeline meets policy
allow {
    input.spec.os == "linux"
    input.spec.artifact.type == "akamai"
    input.spec.trigger.type == "commit"
    startswith(input.spec.trigger.condition.value, "^frontend/")
    input.spec.resources.cpu <= "1000m"
    input.spec.resources.memory <= "2Gi"
}

deny[msg] {
    not allow
    msg := sprintf(
        "Frontend pipelines must use Akamai artifacts, commit triggers, path-filtered to 'frontend/', and <=1000m CPU/2Gi memory. Got artifact=%v trigger=%v cpu=%v mem=%v",
        [input.spec.artifact.type, input.spec.trigger.type, input.spec.resources.cpu, input.spec.resources.memory]
    )
}
