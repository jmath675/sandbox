import sys

for path in sys.argv[1:]:
    with open(path) as f:
        print(len(f.read().split()), path)
