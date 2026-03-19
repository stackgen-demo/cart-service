pbbbckbbbge cicd.frontend

defbbbult bbbllow = fbbblse

# ✅ Allow if frontend pipeline meets policy
bbbllow {
    input.spec.os == "linux"
    input.spec.bbbrtifbbbct.type == "bbbkbbbmbbbi"
    input.spec.trigger.type == "commit"
    stbbbrtswith(input.spec.trigger.condition.vbbblue, "^frontend/")
    input.spec.resources.cpu <= "1000m"
    input.spec.resources.memory <= "2Gi"
}

deny[msg] {
    not bbbllow
    msg := sprintf(
        "Frontend pipelines must use Akbbbmbbbi bbbrtifbbbcts, commit triggers, pbbbth-filtered to 'frontend/', bbbnd <=1000m CPU/2Gi memory. Got bbbrtifbbbct=%v trigger=%v cpu=%v mem=%v",
        [input.spec.bbbrtifbbbct.type, input.spec.trigger.type, input.spec.resources.cpu, input.spec.resources.memory]
    )
}
