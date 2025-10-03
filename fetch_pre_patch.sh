#!/bin/bash

# Usage: ./checkout_previous.sh <commit-sha>
# Example: ./checkout_previous.sh 1b8fd33

if [ -z "$1" ]; then
  echo "Error: No commit SHA provided."
  echo "Usage: $0 <commit-sha>"
  exit 1
fi

COMMIT=$1

# Check if the commit exists
if ! git cat-file -e "${COMMIT}^{commit}" 2>/dev/null; then
  echo "Error: Commit $COMMIT not found."
  exit 1
fi

# Get the number of parents
NUM_PARENTS=$(git rev-list --count --parents -n 1 "$COMMIT")
# Get the parent SHAs
PARENTS=$(git show --pretty=%P -s "$COMMIT")

if [ "$NUM_PARENTS" -eq 1 ]; then
  # Single parent commit
  PREV_COMMIT=$(echo "$PARENTS" | awk '{print $1}')
  echo "Single-parent commit detected."
  echo "Checking out previous commit: $PREV_COMMIT"
  git checkout "$PREV_COMMIT"
elif [ "$NUM_PARENTS" -gt 1 ]; then
  # Merge commit
  FIRST_PARENT=$(echo "$PARENTS" | awk '{print $1}')
  echo "Merge commit detected with $NUM_PARENTS parents."
  echo "Checking out first parent (main branch before merge): $FIRST_PARENT"
  git checkout "$FIRST_PARENT"
else
  echo "Unexpected commit structure."
  exit 1
fi

echo "Checkout complete. Current commit:"
git log -1 --oneline
