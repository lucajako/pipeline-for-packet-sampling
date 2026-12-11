#include "kitsune_bridge.h"

#include <Python.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

int kitsune_bridge_init(

    struct kitsune_bridge *kb,
    const char *python_module_dir,
    int n_features,
    int maxAE,
    int FMgrace,
    int ADgrace
    )
{
    memset(kb, 0, sizeof(*kb));

    kb->n_features = n_features;
    kb->fmgrace = FMgrace;
    kb->adgrace = ADgrace;
    kb->seen = 0;

    kb->feature_buffer = aligned_alloc(64, n_features * sizeof(double));
    if (!kb->feature_buffer) {
        fprintf(stderr, "Failed to allocate Kitsune feature buffer\n");
        return -1;
    }

    memset(kb->feature_buffer, 0, n_features * sizeof(double));

    Py_Initialize();

    if (!Py_IsInitialized()) {
        fprintf(stderr, "Failed to initialize Python interpreter\n");
        free(kb->feature_buffer);
        kb->feature_buffer = NULL;
        return -1;
    }

    /*
     * Add the directory containing kitsune_embedded.py and KitNET.py.
     * Example:
     *   python_module_dir = "."
     * or:
     *   python_module_dir = "/home/luca/Kitsune-py"
     */
    PyObject *sys_path = PySys_GetObject("path"); /* borrowed reference */
    PyObject *path = PyUnicode_FromString(python_module_dir);

    if (!sys_path || !path) {
        PyErr_Print();
        return -1;
    }

    if (PyList_Insert(sys_path, 0, path) != 0) {
        PyErr_Print();
        Py_DECREF(path);
        return -1;
    }

    Py_DECREF(path);

    printf("Python module dir: %s\n", python_module_dir);

    //PyRun_SimpleString(
    //    "import sys\n"
    //    "print('Embedded Python sys.path:')\n"
    //    "for p in sys.path:\n"
    //    "    print('  ', p)\n"
    //);

    PyObject *module = PyImport_ImportModule("kitsune_embedded");
    if (!module) {
        PyErr_Print();
        fprintf(stderr, "Failed to import kitsune_embedded.py\n");
        return -1;
    }

    PyObject *init_func = PyObject_GetAttrString(module, "init_from_buffer");
    PyObject *score_func = PyObject_GetAttrString(module, "score_current");

    if (!init_func || !PyCallable_Check(init_func)) {
        PyErr_Print();
        fprintf(stderr, "Python init_from_buffer() not found or not callable\n");
        Py_XDECREF(init_func);
        Py_DECREF(module);
        return -1;
    }

    if (!score_func || !PyCallable_Check(score_func)) {
        PyErr_Print();
        fprintf(stderr, "Python score_current() not found or not callable\n");
        Py_XDECREF(init_func);
        Py_XDECREF(score_func);
        Py_DECREF(module);
        return -1;
    }

    PyObject *memview = PyMemoryView_FromMemory(
        (char *)kb->feature_buffer,
        n_features * sizeof(double),
        PyBUF_WRITE
    );

    if (!memview) {
        PyErr_Print();
        Py_DECREF(init_func);
        Py_DECREF(score_func);
        Py_DECREF(module);
        return -1;
    }

    // O -> Object
    // i -> integer
    PyObject *ret = PyObject_CallFunction(
        init_func,
        "Oiiii",
        memview,
        n_features,
        maxAE,
        FMgrace,
        ADgrace
    );

    Py_DECREF(memview);
    Py_DECREF(init_func);

    if (!ret) {
        PyErr_Print();
        fprintf(stderr, "Failed to initialize KitNET model\n");
        Py_DECREF(score_func);
        Py_DECREF(module);
        return -1;
    }

    Py_DECREF(ret);

    kb->py_module = module;
    kb->py_score_func = score_func;

    return 0;
}

long long int *kitsune_bridge_feature_buffer(struct kitsune_bridge *kb)
{
    return kb->feature_buffer;
}

int kitsune_bridge_score_current(
    struct kitsune_bridge *kb,
    double *out_score
    )
{
    PyObject *score_func = (PyObject *)kb->py_score_func;

    PyObject *ret = PyObject_CallNoArgs(score_func);

    if (!ret) {
        PyErr_Print();
        return -1;
    }

    double score = PyFloat_AsDouble(ret);
    Py_DECREF(ret);

    if (PyErr_Occurred()) {
        PyErr_Print();
        return -1;
    }

    kb->seen++;

    *out_score = score;

    return 0;
}

int kitsune_bridge_inference_ready(struct kitsune_bridge *kb)
{
    return kb->seen >= (uint64_t)(kb->fmgrace + kb->adgrace);
}

void kitsune_bridge_destroy(struct kitsune_bridge *kb)
{
    Py_XDECREF((PyObject *)kb->py_score_func);
    Py_XDECREF((PyObject *)kb->py_module);

    kb->py_score_func = NULL;
    kb->py_module = NULL;

    free(kb->feature_buffer);
    kb->feature_buffer = NULL;

    if (Py_IsInitialized()) {
        Py_Finalize();
    }
}