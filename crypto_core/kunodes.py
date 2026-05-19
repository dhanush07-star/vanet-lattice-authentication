from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set


@dataclass(frozen=True)
class TreeNode:
    index: int
    left: int | None
    right: int | None
    parent: int | None
    identity: str | None = None

    @property
    def is_leaf(self) -> bool:
        return self.identity is not None


class RevocationTree:
    """Binary-tree helper for Boldyreva-style KUNode experiments.

    The paper uses KUNode to output a compact node set covering all non-revoked
    users. This class gives us a deterministic and testable implementation for
    Sprint-2 revocation validation.
    """

    def __init__(self, identities: Iterable[str]):
        ids = sorted(set(identities))
        if not ids:
            raise ValueError("RevocationTree requires at least one identity")
        self.identities = ids
        self.nodes: Dict[int, TreeNode] = {}
        self.leaf_for_identity: Dict[str, int] = {}
        self._next_index = 1
        self.root = self._build(ids, parent=None)

    def _build(self, ids: List[str], parent: Optional[int]) -> int:
        idx = self._next_index
        self._next_index += 1
        if len(ids) == 1:
            self.nodes[idx] = TreeNode(index=idx, left=None, right=None, parent=parent, identity=ids[0])
            self.leaf_for_identity[ids[0]] = idx
            return idx
        self.nodes[idx] = TreeNode(index=idx, left=None, right=None, parent=parent, identity=None)
        mid = len(ids) // 2
        left = self._build(ids[:mid], parent=idx)
        right = self._build(ids[mid:], parent=idx)
        self.nodes[idx] = TreeNode(index=idx, left=left, right=right, parent=parent, identity=None)
        return idx

    def leaves_under(self, node_index: int) -> Set[str]:
        node = self.nodes[node_index]
        if node.is_leaf:
            return {node.identity} if node.identity is not None else set()
        out: Set[str] = set()
        if node.left is not None:
            out |= self.leaves_under(node.left)
        if node.right is not None:
            out |= self.leaves_under(node.right)
        return out

    def path_to_root(self, identity: str) -> List[int]:
        if identity not in self.leaf_for_identity:
            raise KeyError(identity)
        path = []
        cur: int | None = self.leaf_for_identity[identity]
        while cur is not None:
            path.append(cur)
            cur = self.nodes[cur].parent
        return path

    def ku_nodes(self, revoked: Iterable[str]) -> List[int]:
        revoked_set = set(revoked) & set(self.identities)
        active_set = set(self.identities) - revoked_set
        if not active_set:
            return []

        out: List[int] = []

        def walk(idx: int) -> None:
            leaves = self.leaves_under(idx)
            if leaves <= revoked_set:
                return
            if leaves <= active_set:
                out.append(idx)
                return
            node = self.nodes[idx]
            if node.left is not None:
                walk(node.left)
            if node.right is not None:
                walk(node.right)

        walk(self.root)
        return out

    def is_covered(self, identity: str, ku_nodes: Iterable[int]) -> bool:
        if identity not in self.leaf_for_identity:
            return False
        path = set(self.path_to_root(identity))
        return any(node in path for node in ku_nodes)
