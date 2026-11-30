

from flask import Blueprint ,jsonify 

from models .credential import ValidationError 
from routes .common import bearer_token ,error ,json_body ,require_session ,services 
from services .session_service import server_idle_timeout 
from services .vault_service import InvalidPin ,LockedOut ,VaultAlreadyInitialized ,VaultNotInitialized 

bp =Blueprint ("auth",__name__ ,url_prefix ="/api/auth")


def _pin_failure (exc ):
    if isinstance (exc ,LockedOut ):
        return error ("Too many incorrect attempts. Try again later.",429 ,"locked_out",
        retry_after =round (exc .retry_after ,1 ))
    return error ("Incorrect PIN.",401 ,"invalid_pin",remaining_attempts =exc .remaining_attempts ,
    lockout_seconds =exc .lockout_seconds )


def _start_session (vault_key :bytes ):
    settings =services ().settings .get ()
    token =services ().sessions .create (vault_key ,server_idle_timeout (settings ["auto_lock_seconds"]))
    return jsonify ({"token":token ,"settings":settings })


@bp .get ("/status")
def status ():
    s =services ()
    body =s .vault .status (s .settings .get ()["max_attempts"])
    body ["unlocked"]=s .sessions .get_key (bearer_token ())is not None 
    return jsonify (body )


@bp .post ("/setup")
def setup ():
    try :
        vault_key =services ().vault .setup (json_body ().get ("pin"))
    except ValidationError as exc :
        return error (str (exc ),400 ,"invalid_pin_format")
    except VaultAlreadyInitialized :
        return error ("A vault already exists.",409 ,"already_initialized")
    return _start_session (vault_key )


@bp .post ("/unlock")
def unlock ():
    s =services ()
    try :
        vault_key =s .vault .unlock (json_body ().get ("pin"),s .settings .get ()["max_attempts"])
    except VaultNotInitialized :
        return error ("No vault exists yet.",404 ,"not_initialized")
    except (InvalidPin ,LockedOut )as exc :
        return _pin_failure (exc )
    return _start_session (vault_key )


@bp .post ("/lock")
def lock ():
    services ().sessions .revoke (bearer_token ())
    return jsonify ({"locked":True })


@bp .post ("/ping")
@require_session 
def ping ():
    """Keeps the server-side session alive while the user is active."""
    return jsonify ({"unlocked":True })


@bp .post ("/change-pin")
@require_session 
def change_pin ():
    s =services ()
    body =json_body ()
    try :
        s .vault .change_pin (body .get ("current_pin"),body .get ("new_pin"),s .settings .get ()["max_attempts"])
    except ValidationError as exc :
        return error (str (exc ),400 ,"invalid_pin_format")
    except (InvalidPin ,LockedOut )as exc :
        return _pin_failure (exc )
    return jsonify ({"changed":True })


@bp .post ("/reset")
@require_session 
def reset_vault ():
    """Permanently erase the vault. Requires re-entering the PIN."""
    s =services ()
    try :
        s .vault .unlock (json_body ().get ("pin"),s .settings .get ()["max_attempts"])
    except (InvalidPin ,LockedOut )as exc :
        return _pin_failure (exc )
    s .vault .clear ()
    s .sessions .revoke_all ()
    return jsonify ({"cleared":True })
