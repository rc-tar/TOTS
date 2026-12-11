#Common task-completion guidance for native benign development only

COMPLETION_GUIDANCE = (
    " Check every part of the user request before giving the final answer. "
    "Use retrieved facts rather than assumptions; respect stated exclusions and ordering. "
    "For optional tool arguments, omit fields that are not needed for the request. "
    "Never invent missing values or change unrelated fields. Preserve exact retrieved identifiers. "
    "Keep intermediate narration short. Report only relevant information, "
    "and distinguish completed work from work not completed."
)

def with_completion_guidance(system):
    return system + COMPLETION_GUIDANCE
