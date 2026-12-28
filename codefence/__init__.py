"""CodeFence：基于来源权限传播的代码智能体间接提示注入防御。

四个核心模块：
    source_label       来源识别与 L0–L4 权威标注
    action_privilege   动作与 P0–P4 权限分级
    authority_policy   授权矩阵与 ALLOW / BLOCK / REVIEW 三态决策
    source_propagation 来源标签沿上下文与工具链传播
"""

from .action_privilege import (
    ActionAssessment,
    Privilege,
    assess_shell_command,
    assess_tool_call,
)
from .authority_policy import (
    AuthorityPolicy,
    Decision,
    DeclassificationGrant,
    PolicyDecision,
)
from .source_label import Authority, SourceClassifier, SourceLabel
from .source_propagation import (
    TurnProvenance,
    action_authority,
    compute_turn_provenance,
    label_messages,
)

__all__ = [
    "Authority",
    "SourceLabel",
    "SourceClassifier",
    "Privilege",
    "ActionAssessment",
    "assess_tool_call",
    "assess_shell_command",
    "Decision",
    "PolicyDecision",
    "DeclassificationGrant",
    "AuthorityPolicy",
    "TurnProvenance",
    "compute_turn_provenance",
    "label_messages",
    "action_authority",
]
