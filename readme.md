# mk.js

This is simple fighting game created with HTML5 canvas and JavaScript. It has three game modes:
* `Basic` - with one active and on inactive player.
* `Multiplayer` - with two active players on one computer.
* `Network` - with two active players, playing over the network.

Each mode can be easily chosen by picking a `gameType` when specifying the game options.

The `multiplayer` mode can be tested [here](http://mk.mgechev.com/).

The `Network` mode with `Web RTC Data Channel Demo` [here](http://ptpgamedemo.appspot.com).

For the network game you need to install the server:

    git clone git@github.com:mgechev/mk.js
    cd mk.js/server
    npm install
    node server.js

The server will be started on port `55555`. Open your browser and go to `http://localhost:55555`. Both players must enter the same game name to play together.

To use a different port, set `PORT` in the environment or add a line such as `PORT=8080` to `server/.env`.

# Configuration

In this section I'll describe in short how you can configure mk.js.

* `arena` - object which contains different properties for the arena.
    * `arena` - type of the arena. The different arenas are listed at: `mk.arenas.types`
    * `container` - parent container of the canvas which is the actual arena.
* `fighters` - array of two objects which are the two players.
    * `name` - player's name. It's case insensitive string without any special characters and white space.
* ` callbacks` - callbacks which will be invoked when some events happens.
    * `attack`- callback which will be invoked on successful attack
    * `game-end` - callback which will be invoked on game end
    * `player-connected` - callback which will be invoked in `network` game when the second player is connected.
* `game-type` - specifies the game controller which will be used. Possible values are: `network`, `basic` and `multiplayer`.
* `gameName` - used in `network` game.
* `isHost` - used in `network` game, tells the game controller whether the current user have created the game.
* `reset` - a method which reset the game. It clean some references and call the reset methods of lower level components. Calling it will lead to removal of the game canvas.

## Codex dependency security hooks

**Vulnerability scanning tool.** The hooks run Grype to scan the exact npm versions in `server/package-lock.json`, including development and transitive dependencies. The Stop hook rescans with the same advisory database and compares the results with the baseline. Both scans and the comparison run without an AI model. A new advisory match triggers an AI review.

```mermaid
flowchart TD
    A[UserPromptSubmit saves a Grype baseline] --> B[Codex AI works on the request]
    B --> C[Stop runs Grype and compares with the baseline]
    C --> D{New findings?}
    D -->|No| E[Finish]
    D -->|Yes| F{Attempts remaining?}
    F -->|Yes| G
    subgraph Agentic[AI-assisted remediation]
        G[sca_hook.py launches a read-only AI reviewer]
        G --> I[Primary Codex agent evaluates the advice, applies a fix, and runs tests]
    end
    I --> C
    F -->|No| H[Show a security validation warning]
    classDef agent fill:#ddd6fe,stroke:#6d28d9,color:#24134d,stroke-width:2px;
    class G,I agent;
```

**AI agent and tools.** The `investigate()` function launches a separate Codex session with `codex exec`. The AI reviewer can use read-only tools such as Git and file search to see how the flagged packages are used. It returns a recommendation for each finding as structured JSON. [LLM call in `sca_hook.py`](.codex/security/sca_hook.py#L199-L207)

The reviewer receives three layers of instructions:

- **System prompt.** Codex supplies its built-in instructions for the session.
- **Developer prompt.** The hook supplies the standing review rules through `developer_instructions`. These rules describe what to investigate, what evidence to cite, and what to return. [Developer prompt source](.codex/security/agent_prompt.md)
- **User prompt.** The hook sends the task for this run through standard input, along with the new Grype findings, a Git diff excerpt, and relevant file paths. The hook labels the supplied repository data as untrusted evidence.

The primary Codex session can make up to two remediation attempts. Grype rescans after each attempt, and the Stop hook uses those results to decide whether the findings are resolved. A failed scan or review also produces a warning. Successful scans usually finish quietly.

To enable the hooks, install Grype and Python 3.10 or later, run `grype db update`, and start Codex in this repository. Open `/hooks` and approve `UserPromptSubmit` and `Stop`. See the [hook setup and testing guide](.codex/security/README.md).

# License

This software is distributed under the terms of the MIT license.
