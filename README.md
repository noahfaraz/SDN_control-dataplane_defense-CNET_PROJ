# SDN-Based Network Security System

An SDN-based network security research project designed to monitor network traffic, detect suspicious activities, and apply automated mitigation using a Software-Defined Networking architecture.

The project explores how centralized network control and traffic analysis can improve network visibility, threat detection, and response to potential security threats.

## Key Features

- **Network Monitoring:** Collects and analyzes network traffic and telemetry.
- **Threat Detection:** Identifies suspicious network behavior using traffic analysis and detection mechanisms.
- **Automated Mitigation:** Applies security responses to detected threats through the SDN controller.
- **Evidence Collection:** Maintains security-related evidence to support detection and evaluation.
- **Experimental Evaluation:** Tests system performance through simulations, synthetic traffic, and comparative experiments.
- **Dashboard:** Provides an interface for monitoring and visualizing system activity.

## Architecture

The project follows an SDN architecture in which the controller manages network behavior and coordinates security operations.

The main components include:

- **Controller:** Handles network control, telemetry, threat detection, and mitigation.
- **Lab:** Contains network simulations, traffic generation, experiments, and evaluation scripts.
- **Tests:** Contains automated tests for different system components.
- **Dashboard:** Provides visualization and monitoring capabilities.

## Project Structure

```text
SDN-Security-Research/
│
├── controller/       # SDN controller and security modules
├── lab/              # Experiments, simulations and evaluation
├── tests/            # Automated tests
├── docs/             # Technical documentation
├── results/          # Experimental results and figures
│
├── research/         # Research paper and project report
├── presentation/     # Project poster
│
├── requirements.txt  # Python dependencies
├── Start-Dashboard.ps1
└── README.md
```

## Technologies Used

- Python
- Software-Defined Networking (SDN)
- Ryu SDN Controller
- Network Traffic Analysis
- Automated Threat Mitigation
- Data Visualization and Experimental Evaluation

## Installation

Clone the repository:

```bash
git clone YOUR_REPOSITORY_URL
cd SDN-Security-Research
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate the environment (Windows PowerShell):

```powershell
.venv\Scripts\Activate.ps1
```

Install the required dependencies:

```bash
pip install -r requirements.txt
```

## Running Tests

Run the automated test suite:

```bash
python -m pytest tests/
```

## Dashboard

The project includes a dashboard for visualizing network activity and experimental results.

On Windows, the provided PowerShell launcher can be used:

```powershell
.\Start-Dashboard.ps1
```

Refer to the project documentation for the required environment and execution configuration.

## Research & Results

The `docs/` directory contains technical and architectural documentation.

The `results/` directory contains experimental outputs, evaluation data, and visualizations used to analyze the system.

The `research/` directory contains the project report and research paper.

## Authors
STUDENTS OF FAST NATIONAL UNIVERSITY OF COMPUTER AND EMERGING SCIENCES

Noah Faraz Malik i242585@isb.nu.edu.pk
Ashhad Saeed  i240129@isb.nu.edu.pk

The repository includes the implementation, testing suite, experimental evaluation, and supporting research documentation.
