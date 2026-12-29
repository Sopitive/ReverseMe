"""util.py -- Python fixture"""
LIMIT_VALUE = 10

class Scheduler:
    """runs jobs"""
    def __init__(self):
        self.jobs = []

    def submit(self, job):
        self.jobs.append(job)

    async def drain(self):
        for j in self.jobs:
            pass

def helper_python(n):
    return n * LIMIT_VALUE
