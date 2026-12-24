import Config from "@cocreate/config";

const sessionFields = ["token", "userId", "clientId"];

function cookieAttributes() {
    const secure = window.location.protocol === "https:" ? "; Secure" : "";
    return `Path=/; SameSite=Lax${secure}`;
}

function readCookie(name) {
    if (typeof document === "undefined") return undefined;
    const prefix = `${name}=`;
    const entry = document.cookie.split(";").map(value => value.trim())
        .find(value => value.startsWith(prefix));
    if (!entry) return undefined;
    try {
        return decodeURIComponent(entry.slice(prefix.length));
    } catch {
        return entry.slice(prefix.length);
    }
}

function writeCookie(name, value) {
    if (typeof document === "undefined") return;
    const cookieValue = value ? encodeURIComponent(value) : "";
    const expires = value ? "" : "; Max-Age=0";
    document.cookie = `${name}=${cookieValue}; ${cookieAttributes()}${expires}`;
}

export function getSession() {
    const configuredToken = Config.get("token");
    const cookieToken = readCookie("token");
    const useConfig = Boolean(configuredToken);
    const token = useConfig ? configuredToken : cookieToken;
    if (!token) return {};

    const read = name => useConfig ? Config.get(name) : readCookie(name);
    return Object.fromEntries(sessionFields
        .map(name => [name, name === "token" ? token : read(name)])
        .filter(([, value]) => value !== undefined && value !== null && value !== ""));
}

export function setSession(session = {}) {
    if (typeof session.token !== "string" || !session.token) {
        throw new TypeError("A non-empty authentication token is required");
    }

    const values = {
        token: session.token,
        userId: session.userId,
        clientId: session.clientId ?? Config.get("clientId")
    };
    for (const name of sessionFields) {
        const value = values[name];
        if (value === undefined || value === null || value === "") Config.delete(name);
        else Config.set(name, value);
        writeCookie(name, value);
    }
    return getSession();
}

export function clearSession() {
    for (const name of sessionFields) {
        Config.delete(name);
        writeCookie(name, null);
    }
    return {};
}

export function init() {
    const configuredToken = Config.get("token");
    const cookieToken = readCookie("token");
    if (configuredToken) {
        for (const name of sessionFields) {
            const value = Config.get(name);
            writeCookie(name, value);
        }
    } else if (cookieToken) {
        for (const name of sessionFields) {
            const value = readCookie(name);
            if (value) Config.set(name, value);
            else Config.delete(name);
        }
    }
    return getSession();
}

const Authenticate = { init, getSession, setSession, clearSession };
export default Authenticate;
