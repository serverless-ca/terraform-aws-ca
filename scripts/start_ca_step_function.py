from os import environ
from time import sleep

from boto3 import client


def get_ca_step_function_details():
    """
    Get ARN and name of CA Step function
    """

    stepfunctions_client = client("stepfunctions")

    paginator = stepfunctions_client.get_paginator("list_state_machines")
    step_functions = [s for page in paginator.paginate() for s in page["stateMachines"]]
    # optional CA_PROJECT filter to target one of several CA deployments in the same account
    project = environ.get("CA_PROJECT")
    if project:
        step_functions = [s for s in step_functions if s["name"].startswith(f"{project}-")]
    step_function = [s for s in step_functions if "-ca-" in s["name"]]

    if not step_function:
        project_text = f" for CA project {project}" if project else ""
        raise SystemExit(f"CA Step Function not found{project_text}")

    return step_function[0]["stateMachineArn"], step_function[0]["name"]


def start_ca_step_function(step_function_arn):
    """
    Start CA Step function
    """

    stepfunctions_client = client("stepfunctions")
    return stepfunctions_client.start_execution(stateMachineArn=step_function_arn)


def monitor_step_function_execution(execution_arn):
    """
    Ensure CA Step Function completes without errors
    """

    stepfunctions_client = client("stepfunctions")

    execution_details = stepfunctions_client.describe_execution(executionArn=execution_arn)

    while execution_details["status"] == "RUNNING":
        execution_details = stepfunctions_client.describe_execution(executionArn=execution_arn)
        print(f'"CA Step Function status: {execution_details["status"]}')
        sleep(5)

    return execution_details


if __name__ == "__main__":
    step_function_arn, step_function_name = get_ca_step_function_details()
    print(f"Starting {step_function_name}...")
    execution_arn = start_ca_step_function(step_function_arn)["executionArn"]
    execution_details = monitor_step_function_execution(execution_arn)

    exec_status = execution_details["status"]
    # any terminal status other than SUCCEEDED means the CA did not complete, e.g. FAILED, TIMED_OUT, ABORTED
    if exec_status != "SUCCEEDED":
        print(f"Step Function Output: {execution_details}")
        raise SystemExit(f"Step Function {step_function_name} ended with status {exec_status}")

    print(f"Step Function {step_function_name} completed successfully")
