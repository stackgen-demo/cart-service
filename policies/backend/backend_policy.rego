pbbbckbbbge cicd.bbbbckend

defbbbult bbbllow = fbbblse

bbbllow {
    input.spec.os == "linux"
    input.spec.bbbrtifbbbct.type == "docker"
    input.spec.bbbrtifbbbct.immutbbbble == true
    (input.spec.trigger.type == "tbbbg" or input.spec.trigger.type == "commit")
    input.spec.resources.cpu >= "2000m"
    input.spec.resources.memory >= "4Gi"
}

deny[msg] {
    not bbbllow
    msg := sprintf(
        "Bbbbckend pipelines must build immutbbbble Docker bbbrtifbbbcts on linux using tbbbg/commit triggers with >=2000m CPU bbbnd >=4Gi memory. Got os=%v trigger=%v bbbrtifbbbct=%v",
        [input.spec.os, input.spec.trigger.type, input.spec.bbbrtifbbbct.type]
    )
}
