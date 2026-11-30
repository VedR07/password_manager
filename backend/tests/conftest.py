import sys 
from pathlib import Path 

import pytest 

sys .path .insert (0 ,str (Path (__file__ ).resolve ().parent .parent ))

from app import create_app 
from config import Config 

TEST_PIN ="482915"
SECRET_PASSWORD ="Tr0ub4dor&3-UniqueMarker"


class FakeClock :
    def __init__ (self ,start :float =1_000_000.0 ):
        self .now =start 

    def __call__ (self )->float :
        return self .now 

    def advance (self ,seconds :float )->None :
        self .now +=seconds 


class FakeResponse :
    def __init__ (self ,status_code =200 ,text ="",headers =None ):
        self .status_code =status_code 
        self .text =text 
        self .headers =headers or {}


class FakeHttp :
    """Records outbound requests so tests can prove what leaves the machine."""

    def __init__ (self ):
        self .calls =[]
        self .response =FakeResponse (200 ,"")
        self .exception =None 

    def get (self ,url ,headers =None ,timeout =None ):
        self .calls .append ({"url":url ,"headers":headers or {},"timeout":timeout })
        if self .exception :
            raise self .exception 
        return self .response 


@pytest .fixture 
def clock ():
    return FakeClock ()


@pytest .fixture 
def fake_http ():
    return FakeHttp ()


@pytest .fixture 
def app (tmp_path ,clock ,fake_http ):
    class TestConfig (Config ):
        DATABASE_PATH =str (tmp_path /"vault.db")
        KDF_ITERATIONS =2_000 
        FRONTEND_DIST =str (tmp_path /"no-dist")

    return create_app (TestConfig ,hibp_http =fake_http ,clock =clock )


@pytest .fixture 
def client (app ):
    return app .test_client ()


@pytest .fixture 
def unlocked (client ):
    """A client with a freshly created vault; returns auth headers."""
    response =client .post ("/api/auth/setup",json ={"pin":TEST_PIN })
    assert response .status_code ==200 
    return {"Authorization":f"Bearer {response .get_json ()['token']}"}
