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

At the start of each turn, Codex asks Grype to scan the exact npm versions in `server/package-lock.json`, including development and transitive dependencies. At the end, it scans again with the same advisory database and checks for findings that were absent at the start.

```mermaid
flowchart TD
    A[UserPromptSubmit saves a Grype baseline] --> B[Codex works on the request]
    B --> C[Stop rescans the lockfile]
    C --> D{New findings?}
    D -->|No| E[Finish]
    D -->|Yes| F{Attempts remaining?}
    F -->|Yes| G
    subgraph Agentic[Agentic remediation]
        G[sca_hook.py launches a read-only security agent to recommend fixes]
        G --> I[Primary Codex agent applies a fix and runs relevant tests]
    end
    I --> C
    F -->|No| H[Show a security validation warning]
    classDef agent fill:#ddd6fe,stroke:#6d28d9,color:#24134d,stroke-width:2px;
    class G,I agent;
```

**LLM call.** The `investigate()` function launches a separate, read-only Codex session with `codex exec` and sends it the findings and repository context. [Call site in `sca_hook.py`](.codex/security/sca_hook.py#L204-L209)

Codex gets up to two remediation attempts. A failed scan or review also produces a warning. Successful scans usually finish quietly.

To enable the hooks, install Grype and Python 3.10 or later, run `grype db update`, and start Codex in this repository. Open `/hooks` and approve `UserPromptSubmit` and `Stop`. See the [hook setup and testing guide](.codex/security/README.md).

# License

This software is distributed under the terms of the MIT license.
