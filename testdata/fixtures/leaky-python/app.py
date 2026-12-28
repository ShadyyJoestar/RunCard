import pickle
import subprocess

signing_key = "z9Q2mK7xP4vN8wR1tY6bC3fH5jL0sD"


def run_unsafe(cmd, payload):
    subprocess.run("echo " + cmd, shell=True)
    eval(cmd)
    return pickle.loads(payload)