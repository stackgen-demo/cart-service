package cicd.backend

default allow = false

allow {
    input.spec.os == "linux"
    input.spec.artifact.type == "docker"
    input.spec.artifact.immutable == true
    (input.spec.trigger.type == "tag" or input.spec.trigger.type == "commit")
    input.spec.resources.cpu >= "2000m"
    input.spec.resources.memory >= "4Gi"
}

deny[msg] {
    not allow
    msg := sprintf(
        "Backend pipelines must build immutable Docker artifacts on linux using tag/commit triggers with >=2000m CPU and >=4Gi memory. Got os=%v trigger=%v artifact=%v",
        [input.spec.os, input.spec.trigger.type, input.spec.artifact.type]
    )
}
